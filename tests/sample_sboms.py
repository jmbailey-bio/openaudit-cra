"""Generated-in-memory public examples. Names and bytes are synthetic."""
from hashlib import sha512

DATE = "2026-12-16T09:15:00Z"
DIGEST = sha512(b"synthetic local archive").hexdigest()
BASE = "https://inventory.example/"
NONE = "https://spdx.org/rdf/3.0.1/terms/Core/NoneElement"


def cdx(version="1.6"):
    return {
        "bomFormat": "CycloneDX", "specVersion": version, "version": 1,
        "metadata": {"timestamp": DATE, "authors": [{"name": "Fixture Editor"}],
                     "lifecycles": [{"phase": "build"}],
                     "tools": {"components": [{"name": "Example tool", "version": "2", "type": "application"}]}},
        "components": [{
            "type": "library", "bom-ref": "widget", "name": "Widget", "version": "1.0.0",
            "manufacturer": {"url": [BASE]}, "purl": "pkg:generic/widget@1.0.0",
            "licenses": [{"expression": "Apache-2.0", "acknowledgement": "concluded"}],
            "externalReferences": [{"type": "distribution", "url": BASE+"widget.zip",
                                    "hashes": [{"alg": "SHA-512", "content": DIGEST}]}],
            "properties": [{"name": "bsi:component:"+k, "value": v}
                           for k, v in [("filename", "widget.zip"), ("archive", "archive"),
                                        ("structured", "structured"), ("executable", "non-executable")]],
        }],
        "dependencies": [{"ref": "widget", "dependsOn": []}],
        "compositions": [{"aggregate": "complete", "dependencies": ["widget"]}],
    }


def xml(version="1.6"):
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/{version}" version="1">
 <metadata><timestamp>{DATE}</timestamp></metadata>
 <components>
  <component type="library" bom-ref="widget">
   <manufacturer><url>{BASE}</url></manufacturer>
   <name>Widget</name><version>1.0.0</version>
   <licenses><expression acknowledgement="concluded">Apache-2.0</expression></licenses>
   <purl>pkg:generic/widget@1.0.0</purl>
   <externalReferences><reference type="distribution"><url>{BASE}widget.zip</url>
    <hashes><hash alg="SHA-512">{DIGEST}</hash></hashes></reference></externalReferences>
   <properties>
    <property name="bsi:component:filename">widget.zip</property>
    <property name="bsi:component:executable">non-executable</property>
    <property name="bsi:component:archive">archive</property>
    <property name="bsi:component:structured">structured</property>
   </properties>
  </component>
 </components>
 <dependencies><dependency ref="widget"/></dependencies>
 <compositions><composition><aggregate>complete</aggregate>
  <dependencies><dependency ref="widget"/></dependencies>
 </composition></compositions>
</bom>""".encode("utf-8")


def spdx():
    def element(t, key, **fields):
        return dict(type=t, spdxId=BASE+key, creationInfo="_:c", **fields)

    def relation(i, kind, to):
        return element("Relationship", str(i), relationshipType=kind, to=[to], completeness="complete",
                       **{"from": BASE+"p"})

    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
        {"type": "CreationInfo", "@id": "_:c", "created": DATE, "specVersion": "3.0.1",
         "createdBy": [BASE+"author"], "createdUsing": [BASE+"tool"]},
        element("Organization", "author", name="Example",
                externalIdentifier=[{"type": "ExternalIdentifier", "externalIdentifierType": "email",
                                     "identifier": "contact@inventory.example"}]),
        element("software_Package", "p", name="Widget", software_packageVersion="1.0.0",
                software_packageUrl="pkg:generic/widget@1.0.0", originatedBy=[BASE+"author"]),
        element("software_File", "f", name="widget.zip", software_additionalPurpose=["archive", "container"],
                verifiedUsing=[{"type": "Hash", "algorithm": "sha512", "hashValue": DIGEST}]),
        element("simplelicensing_LicenseExpression", "lic", simplelicensing_licenseExpression="Apache-2.0"),
        relation(1, "hasDistributionArtifact", BASE+"f"), relation(2, "hasConcludedLicense", BASE+"lic"),
        relation(3, "dependsOn", NONE), element("Tool", "tool", name="Example tool"),
        element("software_Sbom", "bom", name="Example SBOM", software_sbomType=["build"],
                element=[BASE+"p", BASE+"f"], rootElement=[BASE+"p"]),
    ]}
