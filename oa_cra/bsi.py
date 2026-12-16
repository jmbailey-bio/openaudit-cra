"""Offline gap profile. Declared coverage and content presence, never a certification."""
from __future__ import annotations
from collections import Counter
import re
from urllib.parse import urlsplit
from . import clock, inventory
from .safety import encoded, require

RULES = {
    "BSI-01": "Separate vulnerability records and CVE metadata from the SBOM.",
    "BSI-02": "Use one supported version and the matching inventory format.",
    "BSI-03": "Declare SHA-512 for each distribution artifact.",
    "BSI-04": "Supply creator, name, version, filename, classification and concluded license.",
    "BSI-05": "Resolve dependency references and declare their completeness.",
}
META = ("sbom_author", "sbom_author_signature", "data_format_name", "data_format_version",
        "generation_context", "timestamp", "tool_name", "tool_version", "sbom_version")
FIELDS = ("component_producer", "dependency_relationship", "hash_value", "hash_algorithm",
          "identifiers", "license", "name", "version")
CLASS = {"executable": ("executable", "non-executable"), "archive": ("archive", "no archive"),
         "structured": ("structured", "unstructured")}
BASE = "bsi:component:"
CDX = ("1.6", "1.7")
TYPES = ("application", "framework", "library", "container", "platform", "operating-system", "device",
         "device-driver", "firmware", "file", "machine-learning-model", "data", "cryptographic-asset")
SPDX = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
MAX_DETAIL = 200


def text(s):
    return type(s) is str and bool(s.strip()) and s.strip().upper() not in ("NOASSERTION", "NONE", "UNKNOWN")


def url(s):
    if not text(s) or any(c.isspace() or ord(c) < 32 for c in s):
        return False
    try:
        parts = urlsplit(s)
        return bool(parts.scheme in ("http", "https") and parts.hostname and
                    parts.username is None and parts.port != 0)
    except ValueError:
        return False


def email(s):
    return text(s) and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", s) is not None


def filename(s):
    return text(s) and s.strip() == s and s.isprintable() and s not in (".", "..") and not {"/", "\\"}.intersection(s)


def objects(value):
    require(type(value) is list and all(type(v) is dict for v in value))
    return value


def strings(value):
    return type(value) is list and all(text(v) for v in value) and len(set(value)) == len(value)


def contact(entity):
    if type(entity) is not dict:
        return False
    urls = entity.get("url", [])
    return ((type(urls) is list and any(url(u) for u in urls))
            or any(email(p.get("email")) for p in objects(entity.get("contact", []))))


def hash512(hashes, *, spdx=False):
    entries = [h for h in objects(hashes) if
               (h.get("type") == "Hash" and h.get("algorithm") == "sha512" if spdx else h.get("alg") == "SHA-512")]
    if len(entries) != 1:
        return False
    s = entries[0].get("hashValue" if spdx else "content")
    return text(s) and bool(re.fullmatch(r"[a-fA-F0-9]{128}", s))


class Observations:
    def __init__(self, indicators):
        self.details, self.rules = [], Counter()
        self.components = self.declared_open = 0
        self.metadata = dict.fromkeys(META, False)
        self.coverage = Counter(dict.fromkeys(FIELDS, 0))
        self.check(not indicators[0], 1, "vulnerability_metadata")
        self.check(not indicators[1], 4, "deprecated_property")

    def check(self, passed, rule, field, component=None):
        if not passed:
            code = f"BSI-{rule:02}"
            self.rules[code] += 1
            if len(self.details) < MAX_DETAIL:
                self.details.append({"rule": code, "field": field, "ordinal": component})

    def meta(self, *flags):
        self.metadata = dict(zip(META, map(bool, flags), strict=True))

    def observe(self, *flags):
        self.components += 1
        require(self.components <= inventory.MAX_COMPONENTS)
        self.coverage.update({k: int(bool(f)) for k, f in zip(FIELDS, flags, strict=True)})

    def report(self):
        self.check(self.components > 0, 4, "component_inventory")
        self.check(self.components > 0, 5, "inventory_graph")
        coverage = {k: {"present": n, "total": self.components} for k, n in self.coverage.items()}
        score = sum(self.metadata.values()) + sum(n == self.components > 0 for n in self.coverage.values())
        return {
            "profile": "OpenAudit gap profile / BSI TR-03183-2 v2.1.0",
            "assessment": "Selected declarations only. No certification, remote lookups or signature validation.",
            "bsi": {"gate": "fail" if self.rules else "pass", "components": self.components,
                            "open_completeness_declarations": self.declared_open,
                            "counts": {rule: self.rules[rule] for rule in RULES}, "findings": self.details,
                            "truncated": sum(self.rules.values()) > len(self.details)},
            "cisa_2026": {"observed": score, "possible": len(META)+len(FIELDS), "metadata": self.metadata,
                          "components": coverage, "basis": "Separate presence indicators. All components per field."},
        }


def components(d):
    meta = d.get("metadata", {})
    require(type(meta) is dict)
    queue = list(reversed(objects(d.get("components", []))))
    if "component" in meta:
        queue.append(meta["component"])
    while queue:
        c = queue.pop()
        require(type(c) is dict)
        yield c
        queue.extend(reversed(objects(c.get("components", []))))


def cdx_graph(d, refs, result):
    known = set(k for k in refs if text(k))
    require(all(v is None or type(v) is str for v in refs))
    result.check(len(known) == len(refs), 5, "unique_bom_ref")
    deps, coverage = {}, {}
    for node in objects(d.get("dependencies", [])):
        key = node.get("ref")
        direct = node.get("dependsOn", [])
        provided = node.get("provides", [])
        valid = (text(key) and key in known and key not in deps and
                 strings(direct) and key not in direct and set(direct) <= known and
                 strings(provided) and key not in provided and set(provided) <= known)
        result.check(valid, 5, "dependency_graph")
        if valid:
            deps[key] = direct
    for entry in objects(d.get("compositions", [])):
        aggregate = entry.get("aggregate")
        left, right = entry.get("assemblies", []), entry.get("dependencies", [])
        valid = (aggregate in ("complete", "incomplete", "unknown") and strings(left) and strings(right)
                 and bool(left or right) and set(left+right) <= known)
        result.check(valid, 5, "aggregate_or_scope")
        if valid:
            result.declared_open += int(aggregate != "complete")
            for key in set(left+right):
                result.check(coverage.setdefault(key, aggregate) == aggregate, 5, "conflicting_declaration")
    return deps, coverage


def cdx(d, out):
    ver, m = d.get("specVersion"), d.get("metadata", {})
    require(type(m) is dict)
    out.check(ver in CDX and not {"spdxVersion", "@graph", "@context"} & d.keys(),
              2, "supported_cyclonedx_version")
    if "$schema" in d:
        out.check(ver in CDX and d["$schema"] in
                  (f"http://cyclonedx.org/schema/bom-{ver}.schema.json",
                   f"https://cyclonedx.org/schema/bom-{ver}.schema.json"), 2, "schema_version")
    if "version" in d:
        out.check(type(d["version"]) is int and d["version"] >= 1, 2, "bom_version")
    tools = m.get("tools", [])
    tools = objects(tools.get("components", []) if type(tools) is dict else tools)
    authors = objects(m.get("authors", []))
    signature = d.get("signature")
    out.meta(any(text(a.get("name")) or email(a.get("email")) for a in authors),
             type(signature) is dict and any(text(signature.get(k)) for k in ("value", "signatureValue")),
             True, text(ver), any(text(l.get("phase")) or text(l.get("name")) for l in objects(m.get("lifecycles", []))),
             clock.valid(m.get("timestamp")), any(text(t.get("name")) for t in tools),
             any(text(t.get("name")) and text(t.get("version")) for t in tools),
             type(d.get("version")) is int and d["version"] >= 1)
    items = list(components(d))
    require(len(items) <= inventory.MAX_COMPONENTS)
    graph, scope = cdx_graph(d, [c.get("bom-ref") for c in items], out)
    for n, c in enumerate(items, 1):
        ref = c.get("bom-ref")
        distributor = c.get("manufacturer")
        producer = contact(distributor)
        out.check(producer, 4, "creator_contact", n)
        out.check(c.get("type") in TYPES, 4, "component_type", n)
        for field in ("name", "version"):
            out.check(text(c.get(field)), 4, field, n)
        licenses = objects(c.get("licenses", []))
        out.check(len(licenses) == 1 and text(licenses[0].get("expression")) and
                  licenses[0].get("acknowledgement") == "concluded", 4, "concluded_expression", n)
        prop = {}
        for p in objects(c.get("properties", [])):
            key = p.get("name")
            require(type(key) is str)
            if key.startswith(BASE):
                prop.setdefault(key[len(BASE):], []).append(p.get("value"))
        names = prop.get("filename", [])
        out.check(len(names) == 1 and filename(names[0]), 4, "filename", n)
        for key, choices in CLASS.items():
            values = prop.get(key, [])
            out.check(len(values) == 1 and values[0] in choices, 4, key, n)
        dist = [r for r in objects(c.get("externalReferences", [])) if r.get("type") == "distribution"]
        out.check(dist and all(text(r.get("url")) and hash512(r.get("hashes", [])) for r in dist),
                  3, "distribution_sha512", n)
        out.check(ref in graph, 5, "dependency_entry", n)
        out.check(ref in scope, 5, "composition_scope", n)
        hashes = objects(c.get("hashes", [])) + [h for r in dist for h in objects(r.get("hashes", []))]
        out.observe(producer or any(type(p) is dict and text(p.get("name")) for p in (distributor, c.get("supplier"))),
                    ref in graph, any(text(h.get("content")) for h in hashes), any(text(h.get("alg")) for h in hashes),
                    any(text(c.get(k)) for k in ("purl", "cpe")) or bool(c.get("swid")),
                    any(text(lic.get("expression")) or bool(lic.get("license")) for lic in licenses),
                    text(c.get("name")), text(c.get("version")))


def assess(raw):
    from .spdx import spdx
    d, indicators = inventory.unpack(raw)
    seen = Observations(indicators)
    if d.get("bomFormat") == "CycloneDX":
        cdx(d, seen)
    elif "@graph" in d:
        spdx(d, seen)
    else:
        seen.check(False, 2, "unsupported_format")
    return seen.report()


def sarif(report, path=None):
    bsi = report["bsi"]
    items = []
    for row in bsi["findings"]:
        code, n = row["rule"], row["ordinal"]
        message = ("Component #"+str(n)+". " if n is not None else "Document. ") + RULES[code]
        issue = {"ruleId": code, "level": "error", "message": {"text": message+" Check "+row["field"]+"."}}
        if path:
            from .safety import safe_rel
            from urllib.parse import quote
            issue["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": quote(safe_rel(path))}}}]
        items.append(issue)
    return encoded({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "OpenAudit CRA inventory",
                   "rules": [{"id": r, "shortDescription": {"text": RULES[r]}} for r in RULES]}},
                   "results": items, "properties": {"truncated": bsi["truncated"],
                   "cisa_2026_fields": report["cisa_2026"]["observed"]}}]})


def command(args):
    require(len(args) in (1, 2) and (len(args) == 1 or args[1] in ("--json", "--sarif")))
    report = assess(inventory.load(args[0], stdin=True))
    print((sarif(report) if args[-1] == "--sarif" else encoded(report)).decode())
    return int(report["bsi"]["gate"] == "fail")
