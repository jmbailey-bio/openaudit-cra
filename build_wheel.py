"""Deterministic pure-Python package, no network or backend dependency."""
import base64
import csv
import hashlib
import io
import os
from pathlib import Path
import sys
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parent
META = tomllib.loads((ROOT/'pyproject.toml').read_text())['project']
NAME, VERSION = META['name'], META['version']
DIST = NAME.replace('-', '_')
TARGET = DIST+'-'+VERSION
WHL = TARGET+'-py3-none-any.whl'
INFO = TARGET+'.dist-info/'


def digest(blob):
    return 'sha256='+base64.urlsafe_b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    if NAME not in ('openaudit-cra','openaudit-agentgate','openaudit-cra-benchmarks','openaudit-agentgate-benchmarks'):
        raise ValueError('Unexpected project')
    product = NAME.split('-')[1]
    sections = ['oa_'+product]
    if NAME.endswith('-benchmarks'):
        sections.append('receipt_'+product)
    files = {}
    for section in sections:
        root = ROOT / section
        if root.resolve() != root or not (root/'__init__.py').is_file():
            raise ValueError('Missing source root')
        for p in root.iterdir():
            if p.suffix not in ('.py','.json'):
                raise ValueError('Unexpected input')
            if not p.is_file() or p.is_symlink() or p.stat().st_nlink != 1:
                raise ValueError('Unsafe wheel member')
            files[p.relative_to(ROOT).as_posix()] = p.read_bytes()
    files[INFO+'WHEEL'] = b'Wheel-Version: 1.0\nGenerator: OpenAudit\nRoot-Is-Purelib: true\nTag: py3-none-any\n'
    files[INFO+'licenses/LICENSE'] = (ROOT/'LICENSE').read_bytes()
    files[INFO+'METADATA'] = (f"Metadata-Version: 2.4\nName: {NAME}\nVersion: {VERSION}\n"
        f"Summary: {META['description']}\nRequires-Python: >=3.11\n"
        'License-Expression: Apache-2.0\nLicense-File: LICENSE\n'
        'Description-Content-Type: text/markdown\n\n'+(ROOT/'README.md').read_text()+'\n').encode()
    files[INFO+'entry_points.txt'] = ('[console_scripts]\n'+NAME+' = '+META['scripts'][NAME]+'\n').encode()
    rows = [(path,digest(data),len(data)) for path,data in sorted(files.items())]
    out = io.StringIO(newline='')
    csv.writer(out, lineterminator='\n').writerows(rows+[(INFO+'RECORD','','')])
    files[INFO+'RECORD'] = out.getvalue().encode()
    with zipfile.ZipFile(Path(wheel_directory)/WHL,'w') as archive:
        for path, raw in sorted(files.items()):
            member = zipfile.ZipInfo(path,(2026,12,16,0,0,0))
            member.create_system = 3
            member.external_attr = 0o100644 << 16
            archive.writestr(member,raw)
    return WHL


def build_sdist(sdist_directory, config_settings=None):
    """Make an offline PEP 517 sdist from the same release inputs as the wheel."""
    import gzip
    import tarfile
    import tempfile

    with tempfile.TemporaryDirectory() as scratch:
        filename = build_wheel(scratch, config_settings)
        with zipfile.ZipFile(Path(scratch) / filename) as wheel:
            members = {p: wheel.read(p) for p in wheel.namelist() if not p.startswith(INFO)}
            members['PKG-INFO'] = wheel.read(INFO + 'METADATA')
    for name in ('build_wheel.py', 'pyproject.toml', 'README.md', 'LICENSE'):
        source = ROOT / name
        if source.resolve() != source or not source.is_file() or source.stat().st_nlink != 1:
            raise ValueError('Unsafe source file')
        members[name] = source.read_bytes()
    output = TARGET + '.tar.gz'
    with (Path(sdist_directory) / output).open('xb') as file:
        with gzip.GzipFile(filename='', mode='wb', fileobj=file, mtime=0) as stream:
            with tarfile.open(fileobj=stream, mode='w', format=tarfile.PAX_FORMAT) as tar:
                for name, data in sorted(members.items()):
                    item = tarfile.TarInfo(TARGET + '/' + name)
                    item.mode, item.mtime, item.size = 0o644, 0, len(data)
                    tar.addfile(item, io.BytesIO(data))
    return output


if __name__ == '__main__':
    if len(sys.argv)!=2:
        raise SystemExit('Supply an empty wheel output directory')
    d = Path(sys.argv[1])
    d.mkdir(exist_ok=True,parents=True)
    if d.is_symlink() or os.path.lexists(d/WHL):
        raise SystemExit('Use a clean output directory')
    print(build_wheel(d))
