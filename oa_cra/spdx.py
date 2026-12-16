"""Compact SPDX 3.0.1 JSON-LD graph profile. References must resolve locally."""
from collections import defaultdict
from .bsi import SPDX, email, filename, hash512, objects, strings, text, url
from .clock import valid
from .safety import require

NONE = "https://spdx.org/rdf/3.0.1/terms/Core/NoneElement"
DECL = ("complete", "incomplete", "noAssertion")


def creator(item):
    return item.get("type") in ("Person", "Organization", "Agent") and any(
        email(x.get("identifier")) if x.get("externalIdentifierType") == "email" else
        (x.get("externalIdentifierType") in ("other", "urlScheme") and url(x.get("identifier")))
        for x in objects(item.get("externalIdentifier", [])))


def spdx(d, out):
    graph = objects(d["@graph"])
    nodes, rels = {}, defaultdict(list)
    unique = []
    for node in graph:
        key = node.get("spdxId", node.get("@id"))
        ok = text(key) and key not in nodes and key != NONE
        out.check(ok, 5, "unique_graph_id")
        if ok:
            nodes[key] = node
            unique.append(node)
    infos = [v for v in graph if v.get("type") == "CreationInfo"]
    versions = bool(infos) and all(v.get("specVersion") == "3.0.1" for v in infos)
    out.check(versions and d.get("@context") == SPDX and not {"bomFormat", "spdxVersion", "specVersion"} & d.keys(),
              2, "spdx_context_and_version")
    for r in unique:
        if r.get("type") == "CreationInfo":
            continue
        out.check(nodes.get(r.get("creationInfo"), {}).get("type") == "CreationInfo", 2, "creation_reference")
        if r.get("type") != "Relationship":
            continue
        fr, to, link = r.get("from"), r.get("to"), r.get("relationshipType")
        ok = (text(fr) and fr in nodes and text(link) and strings(to) and bool(to) and
              all(t in nodes or (len(to) == 1 and t == NONE and link in ("dependsOn", "contains")) for t in to))
        out.check(ok, 5, "resolved_relation")
        if ok:
            rels[fr, link].append(r)
    people = [nodes.get(i, {}) for v in infos for i in v.get("createdBy", [])]
    tools = [nodes.get(i, {}) for v in infos for i in v.get("createdUsing", [])]
    # A detached signature, tool version and SBOM version need separate evidence.
    out.meta(any(text(p.get("name")) or creator(p) for p in people), False,
             d.get("@context") == SPDX, versions,
             any(x.get("type") == "software_Sbom" and x.get("software_sbomType") for x in graph),
             bool(infos) and all(valid(i.get("created")) for i in infos),
             any(t.get("type") == "Tool" and text(t.get("name")) for t in tools), False, False)
    packages = [v for v in unique if v.get("type") == "software_Package"]
    referenced = set()
    inspections = 0
    for n, c in enumerate(packages, 1):
        key = c.get("spdxId")
        out.check(text(key), 5, "package_id", n)
        out.check(text(c.get("name")), 4, "name", n)
        out.check(text(c.get("software_packageVersion")), 4, "version", n)
        authors = c.get("originatedBy", [])
        people = [nodes.get(a, {}) for a in authors] if strings(authors) else []
        out.check(any(map(creator, people)), 4, "creator_contact", n)
        licenses = [nodes[t] for r in rels[key, "hasConcludedLicense"] for t in r["to"]]
        out.check(licenses and all(lic.get("type") == "simplelicensing_LicenseExpression" and
                  text(lic.get("simplelicensing_licenseExpression")) for lic in licenses), 4, "concluded_license", n)
        links = rels[key, "hasDistributionArtifact"]
        files = [nodes[t] for r in links for t in r["to"]]
        out.check(bool(files), 3, "missing_artifact", n)
        out.check(all(r.get("completeness") == "complete" for r in links), 5, "distribution_scope", n)
        hashes = []
        for f in files:
            referenced.add(f.get("spdxId"))
            digest = objects(f.get("verifiedUsing", []))
            inspections += len(digest)+len(f.get("software_additionalPurpose", []))
            require(inspections <= 300_000)
            hashes.extend(h for h in digest if h.get("type") == "Hash")
            out.check(f.get("type") == "software_File" and hash512(digest, spdx=True), 3, "file_sha512", n)
            out.check(filename(f.get("name")), 4, "filename", n)
            purposes = f.get("software_additionalPurpose", [])
            out.check(strings(purposes) and len(set(purposes) & {"container", "firmware"}) == 1,
                      4, "additional_purpose", n)
        deps = rels[key, "dependsOn"] + rels[key, "contains"]
        out.check(bool(deps), 5, "dependency_relation", n)
        for label in ("dependsOn", "contains"):
            matches = rels[key, label]
            markers = set()
            targets = []
            for r in matches:
                mark = r.get("completeness")
                out.check(mark in DECL, 5, "relationship_completeness", n)
                out.declared_open += int(mark in ("incomplete", "noAssertion"))
                markers.add(mark)
                targets.extend(r["to"])
            out.check(len(markers) <= 1 and strings(targets) and (NONE not in targets or len(targets) == 1)
                      and key not in targets and all(t == NONE or nodes[t].get("type") in
                      ("software_File", "software_Package") for t in targets), 5, "dependency_target", n)
        out.observe(any(text(p.get("name")) or creator(p) for p in people), bool(deps),
                    any(text(h.get("hashValue")) for h in hashes), any(text(h.get("algorithm")) for h in hashes),
                    text(c.get("software_packageUrl")) or any(text(i.get("identifier"))
                    for i in objects(c.get("externalIdentifier", []))), bool(licenses),
                    text(c.get("name")), text(c.get("software_packageVersion")))
    out.check(all(v.get("spdxId") in referenced for v in graph if v.get("type") == "software_File"),
              5, "unmapped_file")
