"""Offline CRA triage. Validate a trusted, recent snapshot for every coordinate.
Never transmit a package name, lockfile, advisory, or client identifier.
"""
import os
import re
import time
from pathlib import Path
from . import core, integrity
from .integrity import compare, manifest_pins as pins
from .safety import capture, strict, require, read_at
from .verdict import Result, Row

FEED_NAME = 'openaudit-cra-evidence.json'
MAX_AGE = 86400


def _load_evidence(name, limit):
    # An Action reads only an independently provisioned runner file. A PR cannot
    # bring its own empty feed to make the check pass.
    if 'GITHUB_ACTIONS' in os.environ:
        root = Path(os.environ['RUNNER_TEMP'])
        workspace = Path.cwd()
        require(not root.is_relative_to(workspace))
    else:
        root = Path.cwd() / '.openaudit'
    require(root.is_absolute() and root.resolve() == root)
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        return strict(read_at(fd, name, limit))
    finally:
        os.close(fd)


def load_snapshot():
    return _load_evidence(FEED_NAME, 32 * 1024 * 1024)


def load_pins():
    return _load_evidence(integrity.PIN_FILE, 8 * 1024 * 1024)


def with_pins(snapshot):
    try:
        sidecar = load_pins()
    except FileNotFoundError:
        return snapshot
    require('component_pins' not in snapshot)
    return {**snapshot, 'component_pins':sidecar}


def coordinates(source):
    text = source.read_text()
    kind = core.detect_manifest_format(source)
    if kind in ('cyclonedx', 'package-lock'):
        doc = strict(text)
        if kind == 'cyclonedx':
            require(doc.get('bomFormat') == 'CycloneDX' and doc.get('specVersion') in ('1.4','1.5','1.6','1.7'))
            def check(children):
                require(type(children) is list)
                for c in children:
                    require(type(c) is dict and type(c.get('name')) is str and c['name'])
                    check(c.get('components', []))
            check(doc.get('components'))
        else:
            require(doc.get('lockfileVersion') in (1,2,3))
    elif kind == 'requirements':
        # Parse supported hash options without importing a resolver.
        by_purl={}
        for name,version,_ in integrity.requirements(text):
            key=core._build_purl('PyPI',name,version)
            require(key not in by_purl)
            by_purl[key]=core.PackageSpec('PyPI',name,version,key,source.name)
        require(1 <= len(by_purl) <= 10_000)
        return sorted(by_purl.values())
    elif kind == 'pyproject':
        # Do not interpret a version lower bound as an installed version.
        import tomllib
        project = tomllib.loads(text)['project']
        groups = [project.get('dependencies', []), *project.get('optional-dependencies', {}).values()]
        require(all(type(g) is list for g in groups))
        require(all(re.fullmatch(r'[A-Za-z0-9._-]+\s*==\s*[A-Za-z0-9._+!-]+', dep)
                    for g in groups for dep in g))
    packages = core.parse_manifest(source, kind)
    require(1 <= len(packages) <= 10_000 and all(
        p.ecosystem not in ('', 'unknown') and p.version and p.name and p.purl for p in packages))
    return packages


def review(files, both, snapshot, now=None):
    now = time.time() if now is None else now
    require(type(snapshot) is dict and snapshot.get('format') == 'openaudit-cra-snapshot-v1')
    require(type(snapshot.get('observed')) is int and 0 <= now-snapshot['observed'] < MAX_AGE)
    entries = snapshot['kev']['vulnerabilities']
    require(type(entries) is list and entries and len(entries) == snapshot['kev']['count'])
    index = {entry['cveID']: entry for entry in entries}
    require(len(index) == len(entries) and all(re.fullmatch('CVE-[0-9]{4}-[0-9]{4,}', k) for k in index))
    samples = snapshot['manifests']
    require(type(samples) is dict and set(files) == set(samples))
    output = []
    for path, source in sorted(files.items()):
        sample = samples[path]
        require(sample['sha256'] == source.digest())
        packages = coordinates(source)
        query = sample['by_purl']
        require(type(query) is dict and len(query) == len(packages)
                and set(query) == {p.purl for p in packages})
        for package in packages:
            matches = query[package.purl]
            require(type(matches) is list and all(type(v) is dict and type(v['id']) is str
                    and v['id'] and not v.get('withdrawn') and type(v.get('aliases', [])) is list
                    and 'modified' in v and ('aliases' in v or core._CVE_RE.fullmatch(v['id'])) for v in matches))
            result = core.match_findings([package], {'results':[{'vulns':matches}]}, index)
            require(len(result) == len(matches))
            for v in result:
                require(v.cvss_score is None or 0 <= v.cvss_score <= 10)
                rank = ('critical' if v.cvss_score is not None and v.cvss_score >= 9 else
                        {'error':'high', 'warning':'medium', 'note':'low'}[v.severity])
                output.append(Row('CRA-KEV' if v.is_kev else 'CRA-ADVISORY', rank, path, 1,
                                  package.name+'@'+package.version, v.is_kev, bool(v.fixed_versions)))
                require(len(output) <= 50_000)
    checked=0
    if 'component_pins' in snapshot:
        compared=compare(files,snapshot['component_pins'])
        checked=compared.checked_pins
        output.extend(compared.rows)
        require(len(output)<=50000)
    scores = {'critical':35, 'high':20, 'medium':10, 'low':4}
    score = max(0,100-sum(scores[x.severity] for x in output))
    grade = ('F' if score < 50 or any(x.kev or x.proof or x.severity == 'critical' for x in output) else
             'A' if not output else 'B' if score > 85 else 'C' if score >= 70 else 'D')
    return Result('cra', grade, tuple(output), len(files), both, checked)


def scan():
    return review(*capture('cra'), with_pins(load_snapshot()))
