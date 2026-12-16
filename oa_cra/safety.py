"""Bounded, descriptor-relative POSIX input. Never import code from a checkout."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat

MAX_FILES, MAX_ENTRIES, MAX_BYTES = 512, 12_000, 12 * 1024 * 1024
INDIVIDUAL = 2 * 1024 * 1024
AGENT_DOCS = frozenset({'claude.md', 'agents.md', 'skill.md', '.cursorrules'})
MCP_NAMES = frozenset({'mcp.json', '.mcp.json', 'claude_desktop_config.json'})
CODE = ('.py', '.js', '.ts')
MANIFESTS = frozenset({'bom.json', 'sbom.json', 'requirements.txt', 'pyproject.toml', 'package-lock.json'})
IGNORE = frozenset({'.git', '.openaudit', '.svn', '.hg', 'node_modules', '.venv', 'venv', '__pycache__',
                    '.tox', 'build', 'dist', '.pytest_cache', '.mypy_cache', 'vendor', 'coverage',
                    '.aws', '.gnupg', '.ssh', '.azure', '.config', '.kube', '.docker', 'secrets',
                    '.cache', '.idea', '.npm', '.pypirc', 'library', 'keychains', 'credentials'})
MARKER = '.openaudit-agentgate-root'
ACK = b'local-static-review-v1\n'


def require(ok):
    if not ok:
        raise ValueError('Input outside the supported review contract')


def strict(raw):
    def pairs(items):
        obj = dict(items)
        require(len(obj) == len(items))
        return obj

    def reject(_):
        raise ValueError('Invalid number')
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)
    stack = [(value, 0)]
    n = 0
    while stack:
        v, depth = stack.pop()
        n += 1
        require(n <= 300_000 and depth <= 40)
        if type(v) is dict:
            stack.extend((x, depth + 1) for x in v.values())
        elif type(v) is list:
            stack.extend((x, depth + 1) for x in v)
        elif type(v) is float:
            require(-1e308 <= v <= 1e308)
    return value


def encoded(data):
    return json.dumps(data, separators=(',', ':'), ensure_ascii=True, sort_keys=True, allow_nan=False).encode()


def safe_rel(path):
    require(type(path) is str and len(path) <= 240 and all(
        part not in ('.', '..') and re.fullmatch(r'[A-Za-z0-9._+@ -]{1,120}', part)
        and part.strip() == part for part in path.split('/')))
    return path


def public_label(value):
    # Never relay a raw untrusted string to a Markdown renderer.
    if (type(value) is not str or not re.fullmatch(r'[A-Za-z0-9_./+@ :()-]{1,160}', value)
            or '..' in value or '://' in value or value.startswith('/')
            or re.search(r'(?i)(?:[A-Za-z0-9_-]{36,}|^sk-|ghp_|github_pat_|polar_|bearer|secret|token|password)', value)):
        return 'redacted'
    return value


def stamp(st):
    return st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_nlink


@dataclass(frozen=True)
class Source:
    name: str
    data: bytes

    def read_text(self, encoding='utf-8'):
        require(encoding == 'utf-8' and b'\x00' not in self.data)
        return self.data.decode('utf-8', 'strict')

    def digest(self):
        return hashlib.sha256(self.data).hexdigest()


def read_at(fd, name, limit=INDIVIDUAL):
    require('/' not in name and name not in ('.', '..'))
    before = os.stat(name, dir_fd=fd, follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= limit)
    f = os.open(name, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY, dir_fd=fd)
    with os.fdopen(f, 'rb') as src:
        require(stamp(os.fstat(f)) == stamp(before))
        data = src.read(limit+1)
        require(len(data) == before.st_size and stamp(before) == stamp(os.fstat(f)))
    require(stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) == stamp(before))
    return data


def current_root():
    root = Path.cwd()
    require(root != Path('/') and root != Path.home() and len(root.parts) >= 3 and root.resolve() == root)
    return os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)


def capture(tool, *, require_marker=False):
    require(tool in ('agentgate', 'cra'))
    directory = current_root()
    limits = [0, 0]
    evidence = {}
    flags = set()
    identities = set()
    dev = os.fstat(directory).st_dev

    def visit(fd, prefix='', depth=0):
        before = os.fstat(fd)
        key = before.st_dev, before.st_ino
        require(depth <= 14 and before.st_dev == dev and key not in identities)
        identities.add(key)
        names = []
        with os.scandir(fd) as entries:
            for entry in entries:
                limits[0] += 1
                require(limits[0] <= MAX_ENTRIES)
                names.append(entry.name)
        for name in sorted(names):
            lower = name.casefold()
            if lower in IGNORE or lower.startswith('.env') or lower in {'.ds_store', MARKER}:
                continue
            where = prefix + name
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            require(st.st_dev == dev and not stat.S_ISLNK(st.st_mode))
            if stat.S_ISDIR(st.st_mode):
                child = os.open(name, os.O_NOFOLLOW | os.O_DIRECTORY | os.O_RDONLY, dir_fd=fd)
                try:
                    require(stamp(os.fstat(child)) == stamp(st))
                    visit(child, where + '/', depth+1)
                    require(stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) == stamp(st))
                finally:
                    os.close(child)
                continue
            is_bom = lower in MANIFESTS or lower.endswith('.cdx.json')
            agent_config = lower in AGENT_DOCS or lower in MCP_NAMES
            if stat.S_ISREG(st.st_mode):
                if is_bom or lower in {'openaudit-cra.yml', '.openaudit-cra.yml', 'openaudit-cra.yaml', '.openaudit-cra.yaml'}:
                    flags.add('cra')
                if agent_config or lower in {'openaudit-agentgate.yml', '.openaudit-agentgate.yml', 'openaudit-agentgate.yaml', '.openaudit-agentgate.yaml'}:
                    flags.add('agentgate')
            interested = is_bom if tool == 'cra' else (agent_config or lower.endswith(CODE))
            if not interested:
                continue
            require(len(evidence) < MAX_FILES and stat.S_ISREG(st.st_mode))
            safe_rel(where)
            blob = read_at(fd, name, min(INDIVIDUAL, MAX_BYTES-limits[1]))
            require(stamp(st) == stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)))
            limits[1] += len(blob)
            evidence[where] = Source(where, blob)
        require(stamp(before) == stamp(os.fstat(fd)))
    try:
        if require_marker:
            require(read_at(directory, MARKER, 80) == ACK)
        visit(directory)
        if require_marker:
            require(read_at(directory, MARKER, 80) == ACK)
        require(evidence)
        return evidence, flags == {'cra', 'agentgate'}
    finally:
        os.close(directory)
