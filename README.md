# OpenAudit CRA Free

Check a software inventory or reconstruct a notification timeline locally. Install the [versioned package](https://pypi.org/project/openaudit-cra/1.1.0/) with `python -m pip install openaudit-cra==1.1.0` in an isolated Python 3.11 or 3.12 environment. The [source repository](https://github.com/jmbailey-bio/openaudit-cra) also includes the wheel and its checksum.

## Inventory review and notification timing

OpenAudit is an [SPDX supporter](https://spdx.dev/). The Free CLI checks selected fields in a compact SPDX 3.0.1 JSON-LD inventory. This support implies no membership, certification or endorsement by the SPDX project.

Version 1.1.0 includes two offline commands. Both are independent of the exploitation review below. No feed or license is needed.

~~~sh
openaudit-cra bsi-check build/widget.cdx.json
openaudit-cra bsi-check build/widget.xml --sarif
openaudit-cra bsi-check - --json < build/widget.jsonld
openaudit-cra art14-clock --awareness 2026-12-16T08:10:00Z --kind vulnerability --early-warning 2026-12-16T09:00:00Z --measure-available 2026-12-19T18:30:00Z
openaudit-cra art14-clock --awareness 2026-12-16T08:10:00Z --kind incident --notified 2026-12-17T08:10:00Z
~~~

Use a regular file inside a trusted workspace or pipe UTF-8 bytes to standard input. Local names accept simple path segments without links, dot directories or traversal and use .json, .jsonld, .spdx or .xml. The cap is 8 MiB. Exit 0 means the selected checks passed, 1 means inventory findings, and 2 means incomplete input. The clock may successfully report missing events. Always check each final status.

### What a BSI result covers

The five codes below are local identifiers for a gap profile based on BSI TR-03183-2 v2.1.0. The profile requires an explicit distribution artifact for every assessed component. It checks declarations. Validate the entire file separately against its format schema and compare the inventory to actual delivered software before relying on it.

| Code | What to review |
| --- | --- |
| BSI-01 | Separate vulnerability sections, even empty ones, and CVE metadata from the inventory. Keep a separate VEX record. The indicator search can flag mentions. |
| BSI-02 | Use [CycloneDX](https://cyclonedx.org/specification/overview/) 1.6 or 1.7 JSON or XML, or a compact [SPDX 3.0.1](https://spdx.github.io/spdx-spec/v3.0.1/) JSON-LD graph. Other and future versions need explicit review. |
| BSI-03 | Place exactly one 128-hex SHA-512 value on each distribution reference or associated SPDX file. A digest on the package alone leaves a gap. |
| BSI-04 | Check creator contact, component name, version, filename and concluded license. Each of filename, executable, archive and structured occurs exactly once under the bsi:component prefix. Remove the deprecated associatedLicences property. |
| BSI-05 | Resolve distinct IDs. Every component needs a dependency entry and an explicit composition scope. Use complete, incomplete or unknown. The last two count as open declarations even on a passing run. |

The first component ordinal is 1. The reader visits the metadata component and its children before the main list. It includes nested inventory components. The graph profile addresses component dependencies only. Inventories using service targets, alternate contexts, expanded RDF, undeclared external elements or only an unscoped composition require manual review. In SPDX use locally resolved creation, creator, distribution artifact, concluded license and dependency relationships. A [NoneElement](https://spdx.github.io/spdx-spec/v3.0.1/model/Core/Individuals/NoneElement/) target explicitly records a leaf. A file uses additional purposes to identify archive and executable state, with container or firmware for structure in this profile. Review ambiguous mappings manually.

Output lists at most 200 details and retains all counts. CISA field presence has its own 17-point scale based on the [2026 minimum elements](https://www.cyber.gov.au/publication/2026-minimum-elements-for-a-software-bill-of-materials-sbom). Nine metadata indicators and eight component indicators appear separately. A component point requires coverage of every assessed component. A missing detached signature or unavailable tool or inventory version stays unobserved. No signature is authenticated by this score. It never changes the BSI result. No legal certification follows from either check.

### Time limits and assumptions

Record actual known-offset RFC 3339 times. The tool accepts up to six fractional digits and refuses leap seconds, offset-free times and unknown offsets. Under [CRA Article 14(2) and (4)](https://eur-lex.europa.eu/eli/reg/2024/2847/2024-11-20/eng), act without undue delay. Awareness anchors the 24-hour and 72-hour limits. The vulnerability final report depends on when a corrective or mitigating measure becomes available. The incident final report depends on the stage-two notification actually submitted. If an anchor is missing, its final target remains null.

For the first example above, the 72-hour target is December 19 at 08:10 UTC. The [reported 48-hour interval after early warning](https://www.ncsc.gov.ie/cra/) gives December 18 at 09:00 UTC. Review by the earlier time. This comparison models a reported timer and does not read the portal.

The default targets add 14 elapsed days or one calendar month in UTC, clamping an absent day to month-end. These are operational reminders. Confirm applicability, information already provided and local computation with counsel. For non-hour periods, supply an actual trigger and both `--zone Europe/Berlin` and `--holidays YYYY-MM-DD,YYYY-MM-DD` to calculate a separate end-exclusive UTC boundary under the [working-day convention](https://eur-lex.europa.eu/eli/reg/1971/1182/oj/eng). Supply `none` only when no relevant holidays apply. No holiday database is embedded. Never wait for a calculated deadline or rely on this tool to file.

## Dependency review

Run a single-project, offline dependency review against local OSV and KEV evidence. The scanner returns a failing KEV gate for an applicable advisory with a KEV match. It does not upload inventory, phone home, fetch feeds, file legal reports, or require a license.

Use Python 3.11 or 3.12 on a trusted POSIX machine. Check the local wheel against `SHA256SUMS`. From the directory to inspect, use the absolute path to the verified wheel in place of the relative path below.

~~~sh
uvx --offline --no-index --no-build --no-config --no-python-downloads --from ./wheels/openaudit_cra-1.1.0-py3-none-any.whl openaudit-cra --json
~~~

Use `--sarif` to emit SARIF 2.1.0 or omit the argument for a short Markdown summary. Exit 0 indicates the Free gate passed, 1 means a blocker, and 2 means incomplete input. Preserve the exit status. Supply `.openaudit/openaudit-cra-evidence.json` under the current project. Only use a snapshot from a trusted source. The separate Action can use public feeds on supported hosted runners.

Supported files include pinned Python dependencies, npm package locks, and CycloneDX JSON with versioned components. Files are bounded and processed as data. No compliance, binary integrity or legal determination follows from this review. Each package and matching advisory per manifest counts as one finding. The output can include package names or relative file paths. Store reports accordingly.

## Compare component declarations

Use a reviewed source revision to make the baseline. Run the local Free CLI in that tree with `--export-pins` and save its standard output in a new, protected file outside both checkouts. Require exit 0, record its SHA-256 separately and preserve the input revision. Generate a baseline once per trusted revision. A checksum inside a file cannot authenticate its author.

For local checks, supply that exact file as `.openaudit/openaudit-cra-pins.json` in a clean review directory controlled by the reviewer. Keep proposed changes away from the evidence directory. Use `--check-pins` for an offline comparison without advisories. The command returns JSON and exits 0 for a match, 1 for drift and 2 for incomplete input. The normal advisory scan also picks up these pins. With no baseline the advisory check can still run, and `integrity.status` is `not_checked`.

The comparison binds the manifest path, versioned package URL and algorithm. It compares complete digest sets, including multiple allowed archives for an exact Python pin. It supports component hashes in CycloneDX JSON, npm package-lock v1–v3 integrity strings and exact `requirements.txt` records with `--hash=algorithm:hex`. Conflicting npm v2 declarations stop the review. PEP 621 dependencies do not supply artifact pins here.

- `CRA-HASH-CHANGED` flags a different declared digest set, including a new algorithm on a pinned coordinate.
- `CRA-HASH-MISSING` flags a vanished digest, component or previously pinned coordinate. An intentional rename or version upgrade can also trigger review.
- The JSON lists the manifest, package, algorithm and short before/after IDs derived from the normalized sets. `absent` means there was no value. Short IDs are for display only. The scanner never fetches package bytes. A matching declaration alone cannot verify the artifact.

## Pricing

Free runs locally without a key. Monthly USD pricing is **$39 Pro**, **$119 Team** and **$299 Org**. The **$149 Cloud Bundle** includes both CRA Team and AgentGate Team.

[Purchasing, invoices, data flow and pinned CI examples](PROCUREMENT.md)

## README badge

If you use this check, copy [the static SVG](badges/openaudit-cra.svg) into your own `badges/` folder and paste this line in your README. It shows adoption. It makes no claim about the latest result or certification and needs no badge service.

~~~markdown
[![Uses OpenAudit CRA](./badges/openaudit-cra.svg)](https://github.com/jmbailey-bio/openaudit-cra)
~~~

## Evidence contract

Use one JSON object from a trusted, independent data preparation step. Keep it outside the proposed PR. The verifier checks that the files correspond to the snapshot. An administrator must establish its origin. A digest supplied by the same untrusted writer cannot establish authenticity.

| Field | Meaning |
|---|---|
| `format` | Exact label `openaudit-cra-snapshot-v1` |
| `observed` | Integer Unix seconds when the catalog set was assembled, less than 86,400 seconds old and never in the future |
| `kev` | Nonempty CISA KEV object, containing `count` and `vulnerabilities` with distinct `cveID` values |
| `manifests` | An object keyed by the exact relative POSIX paths of the supported files in this project |
| `manifests[path].sha256` | Lowercase SHA-256 of the original file bytes |
| `manifests[path].by_purl` | Complete map of parsed package URLs including versions to arrays of matched OSV records. Use an empty array for a checked negative. |

Supply expanded [OSV records](https://ossf.github.io/osv-schema/) with ID, modified timestamp and CVE aliases, where applicable. A bare list of IDs cannot answer the KEV question. Keep affected package names, ecosystem and applicable ranges with fix information. The scanner rejects a coordinate or input mismatch. A supported record with no numeric severity may receive an informational rank. The score is a review aid only.

For a sample without customer data, inspect `scenario` in the separate `openaudit-cra-benchmarks` source. The clock and KEV data there are deliberately fictional. Replacing the observation timestamp on an old snapshot invalidates the provenance of the review.
