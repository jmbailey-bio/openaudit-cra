"""Free inventory and time regression checks. No network or signed examples."""
import contextlib
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from oa_cra import bsi, cli, clock, inventory, safety
from sample_sboms import BASE, DATE, DIGEST, NONE, cdx, spdx, xml


def assess(value):
    return bsi.assess(safety.encoded(value) if type(value) is dict else value)


def main(*args):
    out, err = io.StringIO(), io.StringIO()
    with patch.object(sys, "argv", ["openaudit-cra", *args]), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        return cli.main(), out.getvalue(), err.getvalue()


class Profile(unittest.TestCase):
    def fails(self, value, rule):
        assessment = assess(value)["bsi"]
        self.assertEqual(assessment["gate"], "fail")
        self.assertGreater(assessment["counts"]["BSI-%02d" % rule], 0)

    def test_cyclonedx_success(self):
        for ver in ["1.6", "1.7"]:
            for value in [cdx(ver), xml(ver)]:
                self.assertEqual(assess(value)["bsi"]["gate"], "pass")

    def test_spdx_success(self):
        self.assertEqual(assess(spdx())["bsi"]["gate"], "pass")

    def test_cve_empty_and_deep(self):
        for val in ({"vulnerabilities": []}, {"vulnerabilities": None}, {"x": [{"text": "cVe-2030-1234"}]},
                    {"other": [{"name": "cve", "value": "withheld"}]}, {"CVSS": 1}):
            self.fails(dict(cdx(), **val), 1)
        s = spdx()
        s["@graph"][1]["externalIdentifier"][0]["externalIdentifierType"] = "cve"
        self.fails(s, 1)

    def test_spdx_security_node(self):
        s = spdx()
        s["@graph"].append({"type": "security_Vulnerability"})
        self.fails(s, 1)

    def test_xml_vulnerability(self):
        for extra in (b"<vulnerabilities/>", b"<!-- CVE-2030-0001 -->",
                      b"<properties><property name='test'>cv&#101;-2030-1000</property></properties>"):
            self.fails(xml().replace(b"</bom>", extra+b"</bom>"), 1)

    def test_version_floor(self):
        for ver in ["1.5", "1.06", "1.6.1", "2.0", "1.8", 1.7, True, ""]:
            self.fails(cdx(ver), 2)
        self.fails(xml("1.5"), 2)
        self.fails({"spdxVersion": "SPDX-2.3"}, 2)
        s = spdx()
        s["@graph"][0]["specVersion"] = "3.0.0"
        self.fails(s, 2)

    def test_ambiguous_context(self):
        self.fails(dict(cdx(), **{"@graph": []}), 2)
        d = spdx()
        d["@context"] = "https://example.invalid/fake"
        self.fails(d, 2)
        d = spdx()
        d["@graph"][3]["creationInfo"] = "_:missing"
        self.fails(d, 2)

    def test_non_vacuity(self):
        self.fails({"bomFormat": "CycloneDX", "specVersion": "1.6"}, 4)

    def test_weak_distribution_hash(self):
        for alg, digest in (("SHA-256", "a"*64), ("sha512", DIGEST), ("SHA-512", DIGEST[:-1]),
                            ("SHA-512", "x"*128), ("SHA-512", ""), ("SHA-512", DIGEST+"\n")):
            d = cdx()
            d["components"][0]["externalReferences"][0]["hashes"] = [{"alg": alg, "content": digest}]
            self.fails(d, 3)

    def test_no_fallback_to_component_or_other_dist(self):
        d = cdx()
        c = d["components"][0]
        c["hashes"] = c["externalReferences"][0]["hashes"]
        c["externalReferences"].append({"type": "distribution", "url": BASE+"second"})
        self.fails(d, 3)
        c["externalReferences"][0]["type"] = "other"
        self.fails(d, 3)

    def test_hash_cardinality(self):
        d = cdx()
        hashes = d["components"][0]["externalReferences"][0]["hashes"]
        hashes.append(deepcopy(hashes[0]))
        self.fails(d, 3)

    def test_fields_missing_or_repeated(self):
        for i in range(4):
            d = cdx()
            props = d["components"][0]["properties"]
            prop = props.pop(i)
            self.fails(d, 4)
            props.extend([prop, prop])
            self.fails(d, 4)
            props.pop()
            prop["value"] = "unknown"
            self.fails(d, 4)

    def test_deprecated_at_any_level(self):
        self.fails(dict(cdx(), properties=[{"name": "bsi:component:associatedLicences", "value": ""}]), 4)

    def test_contact_or_url(self):
        d = cdx()
        c = d["components"][0]
        c["manufacturer"] = {"contact": [{"email": "office@inventory.example"}]}
        self.assertEqual(assess(d)["bsi"]["gate"], "pass")
        for val in ({"url": [" "]}, {"name": "Example"}, {"contact": [{"email": "office"}]},
                    {"url": ["file:///no"]}, {"url": ["http://"]}):
            c["manufacturer"] = val
            self.fails(d, 4)

    def test_other_fields(self):
        for key in ("name", "type", "version", "licenses"):
            d = cdx()
            del d["components"][0][key]
            self.fails(d, 4)
        d = cdx()
        d["components"][0]["licenses"][0]["acknowledgement"] = "declared"
        self.fails(d, 4)

    def test_explicit_incomplete_distinct_from_pass(self):
        for level in ["incomplete", "unknown"]:
            d = cdx()
            d["compositions"][0]["aggregate"] = level
            result = assess(d)["bsi"]
            self.assertEqual(result["gate"], "pass")
            self.assertEqual(result["open_completeness_declarations"], 1)

    def test_graph_coverage(self):
        for declarations in ([], [{"aggregate": "complete"}], [{"aggregate": "complete", "dependencies": ["bad"]}],
                             [{"aggregate": "partial", "assemblies": ["widget"]}],
                             [{"aggregate": "unknown", "assemblies": ["widget"]},
                              {"aggregate": "complete", "dependencies": ["widget"]}]):
            self.fails(dict(cdx(), compositions=declarations), 5)
        for deps in ([], [{"ref": "widget", "dependsOn": ["widget"]}], [{"ref": "invalid"}],
                     [{"ref": "widget", "dependsOn": ["missing"]}], [{"ref": "widget"}]*2):
            self.fails(dict(cdx(), dependencies=deps), 5)

    def test_main_and_nested(self):
        d = cdx()
        d["metadata"]["component"] = d.pop("components")[0]
        self.assertEqual(assess(d)["bsi"]["gate"], "pass")
        d["metadata"]["component"]["components"] = [{"name": "MISSING"}]
        for rule in (3, 4, 5):
            self.fails(d, rule)

    def test_spdx_only_file(self):
        d = spdx()
        d["@graph"][2]["verifiedUsing"] = d["@graph"][3].pop("verifiedUsing")
        self.fails(d, 3)
        d = spdx()
        d["@graph"][3]["verifiedUsing"][0]["algorithm"] = "sha256"
        self.fails(d, 3)

    def test_spdx_relations(self):
        for i, rule in ((5, 3), (6, 4), (7, 5)):
            s = spdx()
            del s["@graph"][i]
            self.fails(s, rule)
        for val in ("unknown", "complete ", None):
            s = spdx()
            s["@graph"][7]["completeness"] = val
            self.fails(s, 5)
        s = spdx()
        s["@graph"][7]["to"] = [NONE, BASE+"p"]
        self.fails(s, 5)

    def test_spdx_creator_and_structure(self):
        for i, key in ((1, "externalIdentifier"), (2, "originatedBy"), (3, "software_additionalPurpose")):
            s = spdx()
            del s["@graph"][i][key]
            self.fails(s, 4)
        d = spdx()
        d["@graph"][3]["software_additionalPurpose"].append("firmware")
        self.fails(d, 4)

    def test_spdx_duplicate_id(self):
        s = spdx()
        s["@graph"].append(deepcopy(s["@graph"][3]))
        self.fails(s, 5)

    def test_cisa_coverage_not_blended(self):
        value = cdx()
        self.assertEqual(assess(value)["cisa_2026"]["observed"], 16)
        del value["metadata"]
        low = assess(value)
        self.assertLess(low["cisa_2026"]["observed"], 16)
        self.assertEqual(low["bsi"]["gate"], "pass")
        value = cdx()
        value["signature"] = {"algorithm": "Ed25519", "value": "synthetic"}
        value["vulnerabilities"] = []
        high = assess(value)
        self.assertEqual(high["cisa_2026"]["observed"], 17)
        self.assertEqual(high["bsi"]["gate"], "fail")
        self.assertEqual(len(high["cisa_2026"]["components"]), 8)
        self.assertEqual(len(high["cisa_2026"]["metadata"]), 9)

    def test_no_averaging(self):
        d = cdx()
        d["components"].append({"bom-ref": "missing"})
        report = assess(d)["cisa_2026"]
        self.assertEqual(report["components"]["name"], {"present": 1, "total": 2})
        self.assertLess(report["observed"], 10)

    def test_redaction_and_cap(self):
        d = cdx()
        d["components"] = [{"name": "private-example-project"}]*300
        report = assess(d)
        self.assertNotIn(b"private-example-project", bsi.sarif(report)+safety.encoded(report))
        self.assertTrue(report["bsi"]["truncated"])
        self.assertEqual(len(report["bsi"]["findings"]), 200)
        self.assertGreater(sum(report["bsi"]["counts"].values()), 200)

    def test_bad_input(self):
        for data in [b"", b"\x00", b"\xff", b"[]", b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":1e999}',
                     b"<bom/>", b"<!DOCTYPE bom>"+xml(), xml()[:-10], xml().replace(b"Widget", b"<x/>"),
                     xml().replace(b"</bom>", b"<x xmlns='urn:other'/></bom>"),
                     b"["*80+b"]"*80, b" "*(inventory.MAX_INPUT+1)]:
            with self.assertRaises(ValueError):
                assess(data)

    def test_files_and_cli(self):
        with tempfile.TemporaryDirectory() as base, contextlib.chdir(base):
            Path("bom.json").write_bytes(safety.encoded(cdx()))
            Path("link.json").symlink_to("bom.json")
            self.assertEqual(main("bsi-check", "bom.json")[0], 0)
            self.assertEqual(main("bsi-check", "bom.json", "--sarif")[0], 0)
            for bad in ["../bom.json", "link.json", "/bom.json", ".git/bom.json", "bom.py", ".env.json"]:
                self.assertEqual(main("bsi-check", bad)[0], 2)
            Path("bad.xml").write_bytes(xml("1.5"))
            self.assertEqual(main("bsi-check", "bad.xml", "--json")[0], 1)
            os.link("bom.json", "other.json")
            self.assertEqual(main("bsi-check", "bom.json")[0], 2)

    def test_duplicate_xml_properties(self):
        prop = b'<property name="bsi:component:archive">archive</property>'
        self.fails(xml().replace(prop, prop*2), 4)

    def test_deterministic(self):
        value = assess(cdx())
        self.assertEqual(bsi.sarif(value), bsi.sarif(assess(cdx())))


class Clock(unittest.TestCase):
    def test_offset_rollover(self):
        d = clock.deadlines("2026-12-31T23:42:05.125-05:00")
        self.assertEqual(d["early_warning_24h_utc"], "2027-01-02T04:42:05.125000Z")
        self.assertEqual(d["notification_72h_utc"], "2027-01-04T04:42:05.125000Z")

    def test_independent_finals(self):
        d = clock.deadlines(DATE, measure_available="2027-02-26T23:30:00Z", notified="2027-01-31T01:00:00Z")
        self.assertEqual(d["final"]["vulnerability"]["target_utc"], "2027-03-12T23:30:00Z")
        self.assertEqual(d["final"]["incident"]["target_utc"], "2027-02-28T01:00:00Z")
        self.assertEqual(d["notification_72h_utc"], "2026-12-19T09:15:00Z")

    def test_actual_earlier_patch(self):
        d = clock.deadlines(DATE, measure_available="2026-11-09T05:00:00Z")
        self.assertIn("warning", d["final"]["vulnerability"])

    def test_leap(self):
        f = clock.deadlines(DATE, notified="2028-01-31T23:55:01Z")["final"]
        self.assertEqual(f["incident"]["target_utc"], "2028-02-29T23:55:01Z")

    def test_dont_invent(self):
        d = clock.deadlines(DATE)
        self.assertIsNone(d["reported_portal_48h_utc"])
        for f in d["final"].values():
            self.assertIsNone(f["target_utc"])
            self.assertEqual(f["status"], "missing_trigger")

    def test_timer_caution(self):
        for time, first in [("2026-12-16T10:00:00Z", "2026-12-18T10:00:00Z"),
                            ("2026-12-18T23:50:00Z", "2026-12-19T09:15:00Z")]:
            d = clock.deadlines(DATE, early_warning=time)
            self.assertEqual(d["review_by_utc"], first)
            self.assertIn("48h", d["timer_warning"])
            self.assertEqual(d["notification_72h_utc"], "2026-12-19T09:15:00Z")

    def test_calendar_optional(self):
        d = clock.deadlines(DATE, kind="incident", notified="2027-01-31T01:00:00Z",
                            zone="UTC", holidays=["2027-03-01"])
        self.assertEqual(d["final"]["incident"]["calendar"]["end_exclusive_utc"], "2027-03-03T00:00:00Z")
        self.assertNotIn("vulnerability", d["final"])

    def test_invalid_stamps(self):
        for v in ["2026-10-01", "2026-10-01T01:02:03", "2026-02-29T11:00:00Z",
                  "2026-10-01T01:00:63Z", "2026-10-01T11:00:00-00:00",
                  "2026-10-01T01:01:01.0000001Z", "2026-10-01T01:02:03+99:00", True, None]:
            with self.assertRaises(ValueError):
                clock.deadlines(v)

    def test_chronology(self):
        for options in (dict(early_warning="2020-01-01T00:00:00Z"), dict(notified="2000-01-01T00:00:00Z"),
                        dict(kind="incident", measure_available=DATE), dict(kind="vulnerability", notified=DATE),
                        dict(holidays=[]), dict(zone="UTC"), dict(kind="other")):
            with self.assertRaises(ValueError):
                clock.deadlines(DATE, **options)

    def test_cli(self):
        self.assertEqual(main("art14-clock", "--awareness", DATE, "--awareness", DATE)[0], 2)
        self.assertEqual(main("art14-clock", "--awareness", DATE, "--zone", "../../bad", "--holidays", "none",
                              "--notified", DATE)[0], 2)
        status, data, _ = main("art14-clock", "--awareness", DATE)
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(data)["notification_72h_utc"], "2026-12-19T09:15:00Z")
