"""Offline adoption badge contract. Run python3 -IBS tests/test_badge.py."""
import hashlib
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
NAME = "CRA"
PROJECT = "openaudit-cra"
ASSET = ROOT / "badges" / (PROJECT + ".svg")
LABEL = "Uses OpenAudit " + NAME


class AdoptionBadge(unittest.TestCase):
    def test_exact_asset(self):
        self.assertFalse(ASSET.is_symlink())
        data = ASSET.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), "04ea73ae7b5fa85e58008ae4f047172cb23be1bd780f5a1e7b1ac6ca45cb319f")
        self.assertLess(len(data), 1024)

    def test_accessible_nonverdict(self):
        svg = ET.parse(ASSET).getroot()
        self.assertEqual(svg.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertEqual(svg.get("role"), "img")
        self.assertEqual(svg.get("aria-label"), LABEL)
        self.assertEqual(svg.findtext("{*}title"), LABEL)
        self.assertEqual([t.text for t in svg.iterfind(".//{*}text")], ["Uses OpenAudit", NAME])
        self.assertEqual(svg.get("viewBox"), "0 0 {} {}".format(svg.get("width"), svg.get("height")))

    def test_no_network_or_active_content(self):
        data = ASSET.read_text(encoding="utf-8")
        self.assertNotRegex(data.lower(), r"<!|<\?|href|url\(|https?:((?!//www\.w3\.org/2000/svg).)")
        for e in ET.fromstring(data).iter():
            self.assertIn(e.tag.split("}")[-1], {"svg", "title", "g", "path", "rect", "text"})
            self.assertFalse(any(a.lower().startswith("on") or a == "style" for a in e.attrib))

    def test_offline_readme_snippet(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        link = f"[![{LABEL}](./badges/{PROJECT}.svg)](https://github.com/jmbailey-bio/{PROJECT})"
        self.assertEqual(readme.count(link), 1)
        self.assertIn(f"~~~markdown\n{link}\n~~~", readme)
        self.assertIn("](PROCUREMENT.md)", readme.split("## Pricing\n")[1].split("\n## ")[0])
        guide = (ROOT / "PROCUREMENT.md").read_text(encoding="utf-8")
        pins = re.findall(r"^  uses: jmbailey-bio/(openaudit-\w+-action)@([0-9a-f]{40})$", guide, re.M)
        self.assertEqual([p for p, _ in pins], ["openaudit-cra-action", "openaudit-agentgate-action"])


if __name__ == "__main__":
    unittest.main()
