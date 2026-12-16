"""Small offline inventory reader. No context, schema, DTD, URL or package resolution."""
from __future__ import annotations
import os
import re
import sys
import unicodedata
import xml.etree.ElementTree as ET
from .safety import IGNORE, require, safe_rel, read_at, strict, stamp

MAX_INPUT = 8 * 1024 * 1024
MAX_COMPONENTS = 20_000
BAD_KEY = re.compile(r"(?:^|:|/)(?:vulnerabilit(?:ies|y)|cves?|vex|cvss)(?:$|:|/|\[)", re.I)
META_KEY = re.compile(r"(?:^|[:./_-])(?:cve|vulnerabilit(?:y|ies))(?:[._:-]?(?:ids?|refs?|metadata|list|details|records?|data))?$", re.I)
BAD_VALUE = re.compile(r"cve[-_ \u2010-\u2015]\d{4}[-_ \u2010-\u2015]\d{4,}|"
                       r"^security_(?:Vulnerability|.*VulnAssessmentRelationship)|"
                       r"^hasAssociatedVulnerability$|^exploitability-statement$|^vulnerability-assertion$", re.I)


def annotations(value):
    """Return indicators only, never input strings."""
    vulnerability = deprecated = False
    stack = [value]
    while stack:
        item = stack.pop()
        if type(item) is dict:
            for name in item:
                if type(name) is str and META_KEY.search(name.strip()):
                    vulnerability = True
            stack.extend(item.keys())
            stack.extend(item.values())
        elif type(item) is list:
            stack.extend(item)
        elif type(item) is str:
            text = unicodedata.normalize("NFKC", item).strip()
            text.encode("utf-8", "strict")
            vulnerability |= bool(BAD_KEY.search(text) or META_KEY.search(text) or BAD_VALUE.search(text))
            deprecated |= text == "bsi:component:associatedLicences"
    return vulnerability, deprecated


def load(name, *, stdin=False):
    if name == "-" and stdin:
        body = sys.stdin.buffer.read(MAX_INPUT + 1)
        require(0 < len(body) <= MAX_INPUT)
        return body
    parts = safe_rel(name).split("/")
    require(len(parts) <= 12 and all(p.casefold() not in IGNORE and not p.startswith(".") for p in parts))
    require(name.lower().endswith((".json", ".xml", ".jsonld", ".spdx")))
    mode = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fds = [os.open(".", mode)]
    try:
        dev = os.fstat(fds[0]).st_dev
        for part in parts[:-1]:
            fds.append(os.open(part, mode, dir_fd=fds[-1]))
            require(os.fstat(fds[-1]).st_dev == dev)
        require(os.stat(parts[-1], dir_fd=fds[-1], follow_symlinks=False).st_dev == dev)
        body = read_at(fds[-1], parts[-1], MAX_INPUT)
        for parent, child, part in zip(fds, fds[1:], parts[:-1]):
            require(stamp(os.fstat(child)) == stamp(os.stat(part, dir_fd=parent, follow_symlinks=False)))
        return body
    finally:
        for fd in reversed(fds):
            os.close(fd)


def unpack(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_INPUT and b"\0" not in raw)
    text = raw.decode("utf-8-sig")
    if not text.lstrip().startswith("<"):
        value = strict(text)
        require(type(value) is dict)
        return value, annotations(value)
    return xml_inventory(text)


def xml_inventory(text):
    require(not re.search(r"<!\s*(?:DOCTYPE|ENTITY)|<\?(?!xml\s)", text, flags=re.I))
    if text.startswith("<?xml"):
        declaration, marker, _ = text.partition("?>")
        require(marker and len(declaration) < 256)
        if "encoding" in declaration.lower():
            require(re.search(r"""encoding\s*=\s*['"]utf-8['"]""", declaration, re.I))
    parser = ET.XMLPullParser(("start", "end", "comment"))
    count = depth = 0
    root = None
    risk = old = False
    try:
        for i in range(0, len(text), 16_384):
            parser.feed(text[i:i+16_384])
            for event, elem in parser.read_events():
                if event == "comment":
                    a, b = annotations(elem.text)
                elif event == "start":
                    count += 1
                    depth += 1
                    require(depth <= 40 and count <= 160_000 and len(elem.attrib) <= 80)
                    if root is None:
                        root = elem
                        m = re.fullmatch(r"\{http://cyclonedx\.org/schema/bom/([0-9]+\.[0-9]+)\}bom", elem.tag)
                        require(m)
                        version = m.group(1)
                        ns = elem.tag[:-3]
                    require(elem.tag.startswith(ns))
                    elem.tag = elem.tag[len(ns):]
                    a, b = annotations([elem.tag, elem.attrib])
                else:
                    depth -= 1
                    a, b = annotations(elem.text)
                risk |= a
                old |= b
        parser.close()
    except ET.ParseError:
        raise ValueError("Malformed inventory") from None
    require(root is not None and depth == 0)
    for elem in root.iter():
        a, b = annotations(elem.tail)
        risk |= a
        old |= b
        if len(elem):
            require(not (elem.text or "").strip())
        require(not (elem.tail or "").strip())

    def single(parent, name):
        children = parent.findall(name)
        require(len(children) <= 1)
        return children[0] if children else None

    def many(parent, wrapper, name):
        group = single(parent, wrapper)
        if group is None:
            return []
        require(all(child.tag == name for child in group))
        return list(group)

    def text_of(e):
        require(len(e) == 0)
        return e.text or ""

    def get(e, name):
        v = single(e, name)
        return text_of(v) if v is not None else ""

    def hashes(e):
        return [{"alg": h.get("alg"), "content": text_of(h)} for h in many(e, "hashes", "hash")]

    def party(e):
        return {"name": get(e, "name"), "email": get(e, "email"),
                "url": [text_of(z) for z in e.findall("url")],
                "contact": [{"email": get(z, "email")} for z in e.findall("contact")]}

    def component(e):
        record = {"name": get(e, "name"), "type": e.get("type"), "version": get(e, "version"),
                  "bom-ref": e.get("bom-ref"), "purl": get(e, "purl"), "cpe": get(e, "cpe"),
                  "hashes": hashes(e)}
        for role in ("manufacturer", "supplier"):
            who = single(e, role)
            if who is not None:
                record[role] = party(who)
        record["components"] = [component(v) for v in many(e, "components", "component")]
        record["properties"] = [{"name": p.get("name"), "value": text_of(p)}
                                for p in many(e, "properties", "property")]
        licenses = single(e, "licenses")
        if licenses is not None:
            record["licenses"] = [{"expression": text_of(lic), "acknowledgement": lic.get("acknowledgement")}
                                  if lic.tag == "expression" else {"license": get(lic, "id")}
                                  for lic in licenses]
        record["externalReferences"] = [
            {"type": r.get("type"), "url": get(r, "url"), "hashes": hashes(r)}
            for r in many(e, "externalReferences", "reference")]
        return record

    doc = {"bomFormat": "CycloneDX", "specVersion": version,
           "components": [component(c) for c in many(root, "components", "component")]}
    if root.get("version"):
        require(re.fullmatch(r"[1-9][0-9]{0,14}", root.get("version")))
        doc["version"] = int(root.get("version"))
    meta = single(root, "metadata")
    if meta is not None:
        metadata = doc["metadata"] = {"timestamp": get(meta, "timestamp"),
                    "authors": [party(a) for a in many(meta, "authors", "author")],
                    "lifecycles": [{"phase": get(l, "phase"), "name": get(l, "name")}
                                   for l in many(meta, "lifecycles", "lifecycle")]}
        main = single(meta, "component")
        if main is not None:
            metadata["component"] = component(main)
        tools = single(meta, "tools")
        if tools is not None:
            metadata["tools"] = [{"name": get(t, "name"), "version": get(t, "version")}
                                 for t in tools.findall("tool") + many(tools, "components", "component")]
    doc["dependencies"] = []
    for e in many(root, "dependencies", "dependency"):
        require(all(len(d) == 0 and d.tag in ("dependency", "provides") for d in e))
        doc["dependencies"].append({"ref": e.get("ref"), "dependsOn": [d.get("ref") for d in e.findall("dependency")]})
    doc["compositions"] = [{"aggregate": get(e, "aggregate"),
        "assemblies": [v.get("ref") for v in many(e, "assemblies", "assembly")],
        "dependencies": [v.get("ref") for v in many(e, "dependencies", "dependency")]}
        for e in many(root, "compositions", "composition")]
    return doc, (risk, old)
