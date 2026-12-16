"""Compare declared content digests. Only trusted evidence defines prior pins.

Package bytes and targets are never fetched. All digest comparisons use full
decoded values. Short display identifiers are derived after the decision.
"""
from __future__ import annotations
import base64
import binascii
import hashlib
import re
from collections import defaultdict
from . import core
from .safety import Source, strict, encoded, safe_rel, public_label, require
from .verdict import Row, Result

FORMAT = 'openaudit-component-pins-v1'
PIN_FILE = 'openaudit-cra-pins.json'
LENGTH = {'SHA-1':40, 'SHA-256':64, 'SHA-384':96, 'SHA-512':128,
          'SHA3-256':64, 'SHA3-384':96, 'SHA3-512':128, 'MD5':32}
MAX_PINS = 25000


def algorithm(name):
    require(type(name) is str and name.isascii() and 3 <= len(name) <= 12)
    label = name.upper()
    if re.fullmatch('SHA(?:1|256|384|512)', label):
        label = 'SHA-' + label[3:]
    require(label in LENGTH)
    return label


def digest(label, value):
    require(type(value) is str and len(value) == LENGTH[label]
            and re.fullmatch('[A-Fa-f0-9]+', value))
    return value.lower()


def metadata(hashes):
    """CycloneDX declares one exact digest for each algorithm."""
    require(type(hashes) is list and len(hashes) <= 16)
    out = {}
    for item in hashes:
        require(type(item) is dict and set(item) == {'alg','content'})
        alg = algorithm(item['alg'])
        require(alg not in out)
        out[alg] = [digest(alg,item['content'])]
    return out


def sri(integrity):
    require(type(integrity) is str and 0 < len(integrity) <= 32768)
    result = defaultdict(set)
    for token in integrity.split():
        require('-' in token)
        kind, data = token.split('-',1)
        alg = algorithm(kind)
        require(kind.lower() in ('sha1','sha256','sha384','sha512'))
        try:
            raw = base64.b64decode(data, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError('Malformed integrity field') from exc
        require(base64.b64encode(raw).decode('ascii') == data)
        result[alg].add(digest(alg,raw.hex()))
    require(result)
    return {a:sorted(v) for a,v in result.items()}


def requirements(text):
    """A requirements record is one exact version plus zero or more hash options."""
    require(len(text) <= 2*1024*1024)
    buf = []
    for line in text.splitlines():
        value = line.partition('#')[0].strip()
        if value.endswith('\\'):
            buf.append(value[:-1].rstrip())
            continue
        expr = ' '.join([*buf,value]).strip()
        buf.clear()
        if not expr:
            continue
        m = re.fullmatch(r'([A-Za-z0-9._-]+)\s*==\s*([A-Za-z0-9._+!-]+)(?:\s+(.+))?',expr)
        require(m is not None)
        package, version, opts = m.groups()
        package = core.normalize_package_name('PyPI',package)
        result = defaultdict(set)
        if opts:
            for arg in opts.split():
                x = re.fullmatch(r'--hash=([a-zA-Z0-9-]+):([0-9a-fA-F]+)',arg)
                require(x is not None)
                alg = algorithm(x[1])
                result[alg].add(digest(alg,x[2]))
        yield package,version,{a:sorted(values) for a,values in result.items()}
    require(not buf)


def valid_purl(purl):
    require(type(purl) is str and purl.isascii() and len(purl) <= 512 and
            re.fullmatch(r'pkg:[A-Za-z0-9.+_-]+/[A-Za-z0-9@._+%/~-]+@[A-Za-z0-9+._!%-]+(?:[?#][A-Za-z0-9=?#&%:./+_~-]+)?',purl))
    parsed = core._parse_purl(purl)
    require(parsed and all(parsed))
    return parsed


def inventory(source):
    kind = core.detect_manifest_format(source)
    records = {}

    def add(key, hashes):
        valid_purl(key)
        # Conflicting duplicate coordinates are ambiguous, even if one is empty.
        require(key not in records or records[key] == hashes)
        records[key] = hashes
        require(len(records) <= 10000)

    if kind == 'requirements':
        for name,version,values in requirements(source.read_text()):
            add(core._build_purl('PyPI',name,version), values)
    elif kind == 'cyclonedx':
        obj = strict(source.read_text())
        require(obj.get('bomFormat') == 'CycloneDX' and obj.get('specVersion') in ('1.4','1.5','1.6','1.7'))
        def visit(children):
            require(type(children) is list)
            for item in children:
                require(type(item) is dict and type(item.get('name')) is str and item['name'])
                key = item.get('purl')
                if key is None:
                    require(item.get('group') and item.get('version'))
                    key = core._build_purl('Maven',item['group']+':'+item['name'],item['version'])
                eco,name,version = valid_purl(key)
                declared = item['name']
                if eco == 'npm' and item.get('group') and not declared.startswith('@'):
                    declared = item['group']+'/'+declared
                if eco == 'Maven' and item.get('group') and ':' not in declared:
                    declared = item['group']+':'+declared
                require(item.get('version',version)==version and
                        core.normalize_package_name(eco,declared) in (name,name.rsplit('/',1)[-1]))
                add(key, metadata(item.get('hashes',[])))
                visit(item.get('components',[]))
        visit(obj.get('components'))
    elif kind == 'package-lock':
        obj = strict(source.read_text())
        version = obj.get('lockfileVersion')
        require(type(version) is int and version in (1,2,3))
        def walk(entries, legacy):
            require(type(entries) is dict)
            for path,item in entries.items():
                require(type(item) is dict)
                if not path and not legacy:
                    continue
                if item.get('link') is True:
                    require('integrity' not in item)
                    continue
                name = path if legacy else item.get('name') or path.rsplit('node_modules/',1)[-1]
                ver = item.get('version')
                require(type(name) is str and name and type(ver) is str and ver and ver==ver.strip())
                key = core._build_purl('npm',core.normalize_package_name('npm',name),ver)
                # npm v2 can carry a legacy dependency view of the same pins.
                # Do not silently bless conflicting declarations or accept an
                # orphaned mirror as evidence for a removed primary package.
                if legacy and version==2:
                    require(key in records)
                add(key, sri(item['integrity']) if 'integrity' in item else {})
                if legacy:
                    walk(item.get('dependencies',{}),True)
        if version==1:
            require('packages' not in obj)
            walk(obj.get('dependencies'),True)
        else:
            walk(obj.get('packages'),False)
            if version==2 and 'dependencies' in obj:
                walk(obj['dependencies'],True)
    elif kind == 'pyproject':
        # Normal PEP 621 declarations carry no supported component artifact pin.
        return {}
    else:
        raise ValueError('Unsupported component manifest')
    return records


def manifest_pins(files):
    require(1 <= len(files) <= 512)
    table = {}
    for path,src in sorted(files.items()):
        safe_rel(path)
        hashes = {k:v for k,v in inventory(src).items() if v}
        if hashes:
            table[path] = {'sha256':src.digest(), 'by_purl':hashes}
    result = {'format':FORMAT, 'manifests':table, 'checksum':hashlib.sha256(encoded(table)).hexdigest()}
    validate(result)
    return result


def validate(pins):
    require(type(pins) is dict and set(pins)=={'format','manifests','checksum'} and pins['format']==FORMAT)
    refs = pins['manifests']
    require(type(refs) is dict and 0<len(refs)<=512 and
            pins['checksum']==hashlib.sha256(encoded(refs)).hexdigest())
    count = 0
    for file,entry in refs.items():
        safe_rel(file)
        require(type(entry) is dict and set(entry)=={'sha256','by_purl'})
        require(digest('SHA-256',entry['sha256'])==entry['sha256'])
        table = entry['by_purl']
        require(type(table) is dict and 1<=len(table)<=10000)
        for key,items in table.items():
            valid_purl(key)
            require(type(items) is dict and items)
            for label,values in items.items():
                require(algorithm(label)==label and type(values) is list and 1<=len(values)<=256)
                require(all(digest(label,v)==v for v in values) and sorted(set(values))==values)
                count += len(values)
                require(count <= MAX_PINS)
    require(len(encoded(pins))+1 <= 8*1024*1024)
    return refs


def stamp(alg, values):
    if not values:
        return 'absent'
    return hashlib.sha256(encoded([alg,values])).hexdigest()[:16]


def compare(files,pins):
    """Check a trusted baseline, without conflating an advisory with a changed pin."""
    refs = validate(pins)
    require(1 <= len(files) <= 512)
    rows = []
    checked = 0
    for path,entry in sorted(refs.items()):
        current = inventory(files[path]) if path in files else {}
        for purl,want in sorted(entry['by_purl'].items()):
            _,package,version = valid_purl(purl)
            got = current.get(purl,{})
            for alg in sorted(set(want) | set(got)):
                checked += 1
                before, after = want.get(alg,[]), got.get(alg,[])
                if before == after:
                    continue
                rule = 'CRA-HASH-CHANGED' if after else 'CRA-HASH-MISSING'
                rows.append(Row(rule,'high',path,1,package+'@'+version,
                                proof=(alg,stamp(alg,before),stamp(alg,after))))
                require(len(rows)<=50000)
    return Result('cra','F' if rows else 'A',tuple(rows),len(files),checked_pins=checked)
