"""Free static cra checks from the OpenAudit scanner. No checkout, network or license client."""
from __future__ import annotations
import json
import re
import tomllib
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence
PURL_ECOSYSTEM_MAP: dict[str, str] = {
    "pypi": "PyPI",
    "npm": "npm",
    "maven": "Maven",
    "golang": "Go",
    "cargo": "crates.io",
    "nuget": "NuGet",
    "gem": "RubyGems",
    "composer": "Packagist",
    "deb": "Debian",
    "apk": "Alpine",
    "rpm": "Red Hat",
}

ECOSYSTEM_NORMALIZE_MAP: dict[str, str] = {
    "pypi": "PyPI",
    "python": "PyPI",
    "npm": "npm",
    "node": "npm",
    "maven": "Maven",
    "go": "Go",
    "golang": "Go",
    "crates.io": "crates.io",
    "cargo": "crates.io",
    "nuget": "NuGet",
    "rubygems": "RubyGems",
    "packagist": "Packagist",
}

# PEP 508 requirement pattern: name[extras] op version
_PEP508_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\s*\[[^\]]*\])?"
    r"(?:\s*(?P<op>===|==|~=|>=|<=|!=|>|<)\s*(?P<version>[A-Za-z0-9.*_+!-]+))?"
)

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


@dataclass(frozen=True, order=True)
class PackageSpec:
    """Normalized software package coordinate."""

    ecosystem: str
    name: str
    version: str
    purl: str = ""
    source_file: str = ""


@dataclass(frozen=True)
class Finding:
    """Normalized vulnerability finding enriched with KEV and EPSS intelligence."""

    package: PackageSpec
    vuln_id: str
    cve_ids: tuple[str, ...]
    cwe_ids: tuple[str, ...]
    summary: str
    severity: str
    cvss_score: float | None
    epss_score: float | None
    epss_percentile: float | None
    is_kev: bool
    kev_date_added: str | None = None
    kev_due_date: str | None = None
    kev_ransomware_use: str | None = None
    kev_required_action: str | None = None
    fixed_versions: tuple[str, ...] = ()
    references: tuple[str, ...] = ()


def normalize_ecosystem(ecosystem: str) -> str:
    key = ecosystem.strip().lower()
    return ECOSYSTEM_NORMALIZE_MAP.get(key, ecosystem.strip() or "unknown")


def normalize_package_name(ecosystem: str, name: str) -> str:
    eco = normalize_ecosystem(ecosystem)
    cleaned = name.strip()
    if eco == "PyPI":
        return re.sub(r"[-_.]+", "-", cleaned).lower()
    if eco == "npm":
        return cleaned.lower()
    return cleaned


def _build_purl(ecosystem: str, name: str, version: str) -> str:
    eco_lower = normalize_ecosystem(ecosystem).lower()
    purl_type = {
        "pypi": "pypi",
        "npm": "npm",
        "maven": "maven",
        "go": "golang",
        "crates.io": "cargo",
        "nuget": "nuget",
        "rubygems": "gem",
        "packagist": "composer",
    }.get(eco_lower, eco_lower)
    encoded_name = urllib.parse.quote(name, safe="/@")
    if version:
        return f"pkg:{purl_type}/{encoded_name}@{version}"
    return f"pkg:{purl_type}/{encoded_name}"


def _parse_pep508_line(raw: str) -> tuple[str, str] | None:
    """Parse a single PEP 508 dependency string into (normalized_name, version)."""
    # Strip inline comments and environment markers
    line = raw.split("#", 1)[0].split(";", 1)[0].strip()
    if not line:
        return None
    # Skip pip options and editable/path/URL directives
    if line.startswith(("-", "--", "git+", "http://", "https://", ".", "/")):
        return None
    # Strip --hash=... or trailing pip flags
    line = re.split(r"\s+--", line, maxsplit=1)[0].strip()
    # Handle direct URL references like `pkg @ https://...`
    if " @ " in line:
        name_part = line.split(" @ ", 1)[0].strip()
        name_part = re.sub(r"\[[^\]]*\]", "", name_part).strip()
        if not name_part:
            return None
        return (normalize_package_name("PyPI", name_part), "")
    # For comma-separated specifiers (e.g. requests>=2.28,<3.0), prefer == then first
    parts = [p.strip() for p in line.split(",") if p.strip()]
    match = _PEP508_RE.match(parts[0])
    if not match:
        return None
    name = normalize_package_name("PyPI", match.group("name"))
    version = (match.group("version") or "").rstrip(".*")
    for extra_spec in parts[1:]:
        eq_match = re.match(r"^(?:===|==)\s*([A-Za-z0-9._+!-]+)$", extra_spec)
        if eq_match:
            version = eq_match.group(1)
            break
    return (name, version)


def parse_requirements_txt(path: Path) -> list[PackageSpec]:
    """Parse a pip requirements.txt file into normalized PackageSpecs."""
    raw_text = path.read_text(encoding="utf-8")
    # Rejoin backslash line continuations
    joined_lines: list[str] = []
    buffer = ""
    for line in raw_text.splitlines():
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
        else:
            joined_lines.append(buffer + stripped)
            buffer = ""
    if buffer:
        joined_lines.append(buffer)

    specs: set[PackageSpec] = set()
    for line in joined_lines:
        parsed = _parse_pep508_line(line)
        if parsed is None:
            continue
        name, version = parsed
        specs.add(
            PackageSpec(
                ecosystem="PyPI",
                name=name,
                version=version,
                purl=_build_purl("PyPI", name, version),
                source_file=path.name,
            )
        )
    return sorted(specs)


def parse_pyproject_toml(path: Path) -> list[PackageSpec]:
    """Parse PEP 621 [project] dependencies from pyproject.toml using tomllib."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    project = data.get("project", {})
    raw_deps: list[str] = []
    if isinstance(project.get("dependencies"), list):
        raw_deps.extend(str(d) for d in project["dependencies"])
    opt_deps = project.get("optional-dependencies", {})
    if isinstance(opt_deps, dict):
        for group_deps in opt_deps.values():
            if isinstance(group_deps, list):
                raw_deps.extend(str(d) for d in group_deps)

    specs: set[PackageSpec] = set()
    for dep in raw_deps:
        parsed = _parse_pep508_line(dep)
        if parsed is None:
            continue
        name, version = parsed
        specs.add(
            PackageSpec(
                ecosystem="PyPI",
                name=name,
                version=version,
                purl=_build_purl("PyPI", name, version),
                source_file=path.name,
            )
        )
    return sorted(specs)


def parse_package_lock_json(path: Path) -> list[PackageSpec]:
    """Parse npm package-lock.json (lockfileVersion 2 & 3, with v1 fallback)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    specs: set[PackageSpec] = set()

    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            version = str(meta.get("version") or "").strip()
            if not version:
                continue
            name = str(meta.get("name") or "").strip()
            if not name:
                # Extract package name after last "node_modules/" segment
                marker = "node_modules/"
                if marker in pkg_path:
                    name = pkg_path.rsplit(marker, 1)[-1]
                else:
                    name = pkg_path
            norm_name = normalize_package_name("npm", name)
            if not norm_name:
                continue
            specs.add(
                PackageSpec(
                    ecosystem="npm",
                    name=norm_name,
                    version=version,
                    purl=_build_purl("npm", norm_name, version),
                    source_file=path.name,
                )
            )
    elif isinstance(data.get("dependencies"), dict):
        def _walk_v1(dep_map: dict[str, Any]) -> None:
            for dep_name, meta in dep_map.items():
                if not isinstance(meta, dict):
                    continue
                ver = str(meta.get("version") or "").strip()
                if ver:
                    norm_name = normalize_package_name("npm", dep_name)
                    specs.add(
                        PackageSpec(
                            ecosystem="npm",
                            name=norm_name,
                            version=ver,
                            purl=_build_purl("npm", norm_name, ver),
                            source_file=path.name,
                        )
                    )
                nested = meta.get("dependencies")
                if isinstance(nested, dict):
                    _walk_v1(nested)

        _walk_v1(data["dependencies"])

    return sorted(specs)


def _parse_purl(purl: str) -> tuple[str, str, str] | None:
    """Parse a Package URL (pkg:type/namespace/name@version?qualifiers#subpath)."""
    if not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("#", 1)[0].split("?", 1)[0]
    if "/" not in body:
        return None
    purl_type, rest = body.split("/", 1)
    if "@" in rest:
        name_part, version = rest.rsplit("@", 1)
    else:
        name_part, version = rest, ""
    decoded_name = urllib.parse.unquote(name_part)
    ecosystem = PURL_ECOSYSTEM_MAP.get(purl_type.lower(), normalize_ecosystem(purl_type))
    if ecosystem == "Maven" and "/" in decoded_name:
        decoded_name = decoded_name.replace("/", ":", 1)
    norm_name = normalize_package_name(ecosystem, decoded_name)
    return (ecosystem, norm_name, urllib.parse.unquote(version))


def parse_cyclonedx_json(path: Path) -> list[PackageSpec]:
    """Parse a CycloneDX JSON SBOM (1.4 / 1.5 / 1.6) into PackageSpecs."""
    data = json.loads(path.read_text(encoding="utf-8"))
    specs: set[PackageSpec] = set()

    def _visit_components(components: Any) -> None:
        if not isinstance(components, list):
            return
        for comp in components:
            if not isinstance(comp, dict):
                continue
            purl = str(comp.get("purl") or "").strip()
            ecosystem = ""
            name = str(comp.get("name") or "").strip()
            version = str(comp.get("version") or "").strip()
            group = str(comp.get("group") or "").strip()

            if purl:
                parsed = _parse_purl(purl)
                if parsed:
                    ecosystem, name, purl_ver = parsed
                    if purl_ver:
                        version = purl_ver
            if not ecosystem:
                ecosystem = "Maven" if group else "unknown"
            if group and ecosystem == "Maven" and ":" not in name:
                name = f"{group}:{name}"
            elif group and ecosystem == "npm" and not name.startswith("@"):
                name = f"{group}/{name}"

            if name:
                norm_eco = normalize_ecosystem(ecosystem)
                norm_name = normalize_package_name(norm_eco, name)
                specs.add(
                    PackageSpec(
                        ecosystem=norm_eco,
                        name=norm_name,
                        version=version,
                        purl=purl or _build_purl(norm_eco, norm_name, version),
                        source_file=path.name,
                    )
                )
            if "components" in comp:
                _visit_components(comp["components"])

    _visit_components(data.get("components", []))
    return sorted(specs)


def detect_manifest_format(path: Path) -> str:
    """Detect manifest format from filename and lightweight content inspection."""
    lower = path.name.lower()
    if lower.endswith(".toml") or lower == "pyproject.toml":
        return "pyproject"
    if lower == "package-lock.json" or lower.endswith("package-lock.json"):
        return "package-lock"
    if lower.endswith(".txt") or "requirements" in lower:
        return "requirements"
    if lower.endswith(".json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                if data.get("bomFormat") == "CycloneDX" or "components" in data:
                    return "cyclonedx"
                if "lockfileVersion" in data or "packages" in data:
                    return "package-lock"
        except json.JSONDecodeError:
            pass
    raise ValueError(f"Unable to detect manifest format for {path}")


def parse_manifest(path: Path, fmt: str = "auto") -> list[PackageSpec]:
    """Parse any supported manifest or SBOM format into normalized PackageSpecs."""
    resolved = detect_manifest_format(path) if fmt == "auto" else fmt.lower()
    if resolved == "requirements":
        return parse_requirements_txt(path)
    if resolved == "pyproject":
        return parse_pyproject_toml(path)
    if resolved == "package-lock":
        return parse_package_lock_json(path)
    if resolved == "cyclonedx":
        return parse_cyclonedx_json(path)
    raise ValueError(f"Unsupported manifest format: {fmt}")


def _extract_cves(vuln: dict[str, Any]) -> tuple[str, ...]:
    cves: set[str] = set()
    vid = str(vuln.get("id") or "")
    if _CVE_RE.match(vid):
        cves.add(vid.upper())
    for alias in vuln.get("aliases", []) or []:
        if _CVE_RE.match(str(alias)):
            cves.add(str(alias).upper())
    return tuple(sorted(cves))


def _extract_cwes(vuln: dict[str, Any], kev_entry: dict[str, Any] | None) -> tuple[str, ...]:
    cwes: set[str] = set()
    db_spec = vuln.get("database_specific")
    if isinstance(db_spec, dict):
        for cwe in db_spec.get("cwe_ids", []) or []:
            cwes.add(str(cwe).upper())
    if kev_entry:
        for cwe in kev_entry.get("cwes", []) or []:
            cwes.add(str(cwe).upper())
    return tuple(sorted(cwes))


def _extract_cvss(vuln: dict[str, Any]) -> float | None:
    # Support direct numeric score in database_specific or severity list
    db_spec = vuln.get("database_specific")
    if isinstance(db_spec, dict) and isinstance(db_spec.get("cvss_score"), (int, float)):
        return float(db_spec["cvss_score"])
    for sev in vuln.get("severity", []) or []:
        if not isinstance(sev, dict):
            continue
        score = sev.get("score")
        if isinstance(score, (int, float)):
            return float(score)
        if isinstance(score, str):
            try:
                return float(score)
            except ValueError:
                pass
    return None


def _extract_fixed_versions(vuln: dict[str, Any], pkg: PackageSpec) -> tuple[str, ...]:
    fixed: set[str] = set()
    for aff in vuln.get("affected", []) or []:
        if not isinstance(aff, dict):
            continue
        aff_pkg = aff.get("package", {})
        if isinstance(aff_pkg, dict) and aff_pkg.get("name"):
            aff_eco = normalize_ecosystem(str(aff_pkg.get("ecosystem") or pkg.ecosystem))
            aff_name = normalize_package_name(aff_eco, str(aff_pkg["name"]))
            if aff_name != pkg.name:
                continue
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    fixed.add(str(ev["fixed"]))
    return tuple(sorted(fixed))


def _extract_references(vuln: dict[str, Any]) -> tuple[str, ...]:
    refs: list[str] = []
    for ref in vuln.get("references", []) or []:
        if isinstance(ref, dict) and ref.get("url"):
            refs.append(str(ref["url"]))
    return tuple(sorted(set(refs)))


def _compute_sarif_level(
    is_kev: bool, cvss_score: float | None, epss_score: float | None
) -> str:
    if is_kev:
        return "error"
    if (cvss_score is not None and cvss_score >= 7.0) or (
        epss_score is not None and epss_score >= 0.5
    ):
        return "error"
    if (cvss_score is not None and cvss_score >= 4.0) or (
        epss_score is not None and epss_score >= 0.1
    ):
        return "warning"
    return "note"


def _match_osv_pairs(
    packages: Sequence[PackageSpec], osv_data: dict[str, Any]
) -> list[tuple[PackageSpec, dict[str, Any]]]:
    """Pair PackageSpecs with matching OSV vulnerability objects."""
    pairs: list[tuple[PackageSpec, dict[str, Any]]] = []
    seen: set[tuple[str, str, str, str]] = set()

    def _add(pkg: PackageSpec, vuln: dict[str, Any]) -> None:
        vid = str(vuln.get("id") or "UNKNOWN")
        key = (pkg.ecosystem, pkg.name, pkg.version, vid)
        if key not in seen:
            seen.add(key)
            pairs.append((pkg, vuln))

    # Mode 1: Standard OSV /v1/querybatch positional `results` array
    results = osv_data.get("results")
    if isinstance(results, list):
        pkg_lookup = {
            (p.ecosystem, p.name): p for p in packages
        }
        for idx, res in enumerate(results):
            if not isinstance(res, dict):
                continue
            vulns = res.get("vulns", [])
            if not isinstance(vulns, list):
                continue
            # If result explicitly carries a package object, match by name/eco; else positional
            explicit_pkg = res.get("package")
            target_pkg: PackageSpec | None = None
            if isinstance(explicit_pkg, dict) and explicit_pkg.get("name"):
                eco = normalize_ecosystem(str(explicit_pkg.get("ecosystem") or ""))
                nm = normalize_package_name(eco, str(explicit_pkg["name"]))
                target_pkg = pkg_lookup.get((eco, nm))
            elif idx < len(packages):
                target_pkg = packages[idx]

            if target_pkg is None:
                continue
            for v in vulns:
                if isinstance(v, dict):
                    # If the vuln specifies `affected`, verify package matches when available
                    affected = v.get("affected")
                    if isinstance(affected, list) and affected:
                        matched_any = False
                        for aff in affected:
                            aff_pkg = aff.get("package", {}) if isinstance(aff, dict) else {}
                            if aff_pkg.get("name"):
                                aff_eco = normalize_ecosystem(
                                    str(aff_pkg.get("ecosystem") or target_pkg.ecosystem)
                                )
                                aff_name = normalize_package_name(aff_eco, str(aff_pkg["name"]))
                                if aff_eco == target_pkg.ecosystem and aff_name == target_pkg.name:
                                    matched_any = True
                                    break
                        if matched_any:
                            _add(target_pkg, v)
                    else:
                        _add(target_pkg, v)

    # Mode 2: Flat `vulns` list matched via `affected[].package`
    flat_vulns = osv_data.get("vulns")
    if isinstance(flat_vulns, list):
        by_coord: dict[tuple[str, str], list[PackageSpec]] = {}
        for p in packages:
            by_coord.setdefault((p.ecosystem, p.name), []).append(p)
        for v in flat_vulns:
            if not isinstance(v, dict):
                continue
            for aff in v.get("affected", []) or []:
                aff_pkg = aff.get("package", {}) if isinstance(aff, dict) else {}
                if not aff_pkg.get("name"):
                    continue
                eco = normalize_ecosystem(str(aff_pkg.get("ecosystem") or ""))
                nm = normalize_package_name(eco, str(aff_pkg["name"]))
                versions = set(str(x) for x in (aff.get("versions") or []))
                for pkg in by_coord.get((eco, nm), []):
                    if not versions or not pkg.version or pkg.version in versions:
                        _add(pkg, v)

    return pairs


def match_findings(
    packages: Sequence[PackageSpec],
    osv_data: dict[str, Any],
    kev_index: dict[str, dict[str, Any]],
    epss_index: dict[str, tuple[float, float | None]] | None = None,
) -> list[Finding]:
    """Correlate OSV findings against CISA KEV and FIRST EPSS."""
    epss_map = epss_index or {}
    pairs = _match_osv_pairs(packages, osv_data)
    findings: list[Finding] = []

    for pkg, vuln in pairs:
        vuln_id = str(vuln.get("id") or "UNKNOWN")
        cve_ids = _extract_cves(vuln)

        kev_entry: dict[str, Any] | None = None
        for cve in cve_ids:
            if cve in kev_index:
                kev_entry = kev_index[cve]
                break
        is_kev = kev_entry is not None

        cwe_ids = _extract_cwes(vuln, kev_entry)
        cvss_score = _extract_cvss(vuln)

        best_epss: float | None = None
        best_pct: float | None = None
        for cve in cve_ids:
            if cve in epss_map:
                sc, pct = epss_map[cve]
                if best_epss is None or sc > best_epss:
                    best_epss = sc
                    best_pct = pct

        summary = str(
            vuln.get("summary")
            or (kev_entry.get("shortDescription") if kev_entry else "")
            or vuln.get("details")
            or f"Vulnerability {vuln_id} in {pkg.name}@{pkg.version}"
        ).strip()

        findings.append(
            Finding(
                package=pkg,
                vuln_id=vuln_id,
                cve_ids=cve_ids,
                cwe_ids=cwe_ids,
                summary=summary,
                severity=_compute_sarif_level(is_kev, cvss_score, best_epss),
                cvss_score=cvss_score,
                epss_score=best_epss,
                epss_percentile=best_pct,
                is_kev=is_kev,
                kev_date_added=str(kev_entry["dateAdded"]) if kev_entry and kev_entry.get("dateAdded") else None,
                kev_due_date=str(kev_entry["dueDate"]) if kev_entry and kev_entry.get("dueDate") else None,
                kev_ransomware_use=(
                    str(kev_entry["knownRansomwareCampaignUse"])
                    if kev_entry and kev_entry.get("knownRansomwareCampaignUse")
                    else None
                ),
                kev_required_action=(
                    str(kev_entry["requiredAction"])
                    if kev_entry and kev_entry.get("requiredAction")
                    else None
                ),
                fixed_versions=_extract_fixed_versions(vuln, pkg),
                references=_extract_references(vuln),
            )
        )

    findings.sort(
        key=lambda f: (
            not f.is_kev,
            -(f.epss_score if f.epss_score is not None else -1.0),
            f.package.ecosystem,
            f.package.name,
            f.package.version,
            f.vuln_id,
        )
    )
    return findings
