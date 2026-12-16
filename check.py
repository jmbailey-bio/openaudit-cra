"""Quick no-network check. Run python3 -IBS check.py in a clean reviewed copy."""
from pathlib import Path
import hashlib
import json
import sys
import unittest
from unittest.mock import patch

if not sys.flags.isolated or not sys.flags.no_site or not sys.flags.dont_write_bytecode:
    raise SystemExit('Use python3 -IBS check.py')
ROOT = Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from oa_cra import scanner
from oa_cra.safety import Source,encoded,strict


class Package(unittest.TestCase):
    def test_pins(self):
        entries=(ROOT/'SHA256SUMS').read_text().splitlines()
        self.assertTrue(entries)
        for line in entries:
            pin,rel=line.split('  ',1)
            p=ROOT / rel
            self.assertEqual(p.resolve(),p)
            self.assertTrue(p.is_relative_to(ROOT))
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(),pin)
    def test_duplicate_keys(self):
        with self.assertRaises(ValueError):strict('{"id":1,"id":1}')
    def test_case(self):
        result=example()
        self.assertGreater(result.blocked(),0)
        self.assertEqual('FAIL',result.counts()['gate'])
        self.assertNotIn(b'PRIVATE_EXAMPLE',result.sarif())
        self.assertNotIn('PRIVATE_EXAMPLE',result.markdown())
        self.assertNotIn('POLAR_LICENSE_KEY',result.markdown(licensed=True))
        self.assertEqual('2.1.0',strict(result.sarif())['version'])
    def test_empty_feed_refused(self):
        with self.assertRaises(ValueError):scanner.review({},False,{},0)
    def test_snapshot(self):
        self.assertEqual(0,example(False).blocked())


def example(hit=True):
    source=Source('requirements.txt',b'sample-unit==1.0.0\n')
    tag='CVE-2099-123456'
    findings=[{'id':'EXAMPLE','modified':'2026-12-16T12:00:00Z','aliases':[tag],'summary':'PRIVATE_EXAMPLE'}]
    snapshot={'format':'openaudit-cra-snapshot-v1','observed':1000,
              'kev':{'count':1,'vulnerabilities':[{'cveID':tag if hit else 'CVE-2099-0000001'}]},
              'manifests':{source.name:{'sha256':source.digest(),'by_purl':{'pkg:pypi/sample-unit@1.0.0':findings}}}}
    return scanner.review({source.name:source},False,snapshot,now=1000)

if __name__=="__main__":
    with patch("socket.socket",side_effect=AssertionError("Network disabled")):
        unittest.main()
