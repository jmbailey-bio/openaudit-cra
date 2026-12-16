"""Offline examples. From the reviewed project, use python3 -IBS tests/test_integrity.py."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

if __name__ == '__main__':
    assert sys.flags.isolated and sys.flags.no_site
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from oa_cra import scanner
from oa_cra.safety import Source, encoded

PURL='pkg:pypi/alpha@1.2.0'
A=hashlib.sha512(b'a').hexdigest()
B=hashlib.sha512(b'b').hexdigest()
S=hashlib.sha256(b'a').hexdigest()
def bom(value=A, alg='SHA-512', key=PURL, nested=False):
    c={'type':'library','purl':key,'name':'alpha','version':'1.2.0'}
    if value is not None:
        c['hashes']=[{'alg':alg,'content':value}]
    if nested:
        c={'type':'library','name':'outer','version':'2','purl':'pkg:pypi/outer@2','components':[c]}
    return {'bomFormat':'CycloneDX','version':1,'specVersion':'1.6','components':[c]}
def source(d,name='bom.json'):
    return {name:Source(name,d if type(d) is bytes else encoded(d))}
def assess(left,right,filename='bom.json'):
    return scanner.compare(source(right,filename),scanner.pins(source(left,filename)))
def sri(v):
    return 'sha512-'+base64.b64encode(bytes.fromhex(v)).decode()
def lock(val,version=3):
    entry={'version':'1.2.0','integrity':sri(val)}
    return {'lockfileVersion':version,**({'packages':{'node_modules/@unit/alpha':entry}}
                 if version!=1 else {'dependencies':{'alpha':entry}})}
def snapshot(files):
    return {'format':'openaudit-cra-snapshot-v1','observed':25,
        'manifests':{'bom.json':{'sha256':files['bom.json'].digest(),'by_purl':{PURL:[]}}},
        'kev':{'count':1,'vulnerabilities':[{'cveID':'CVE-2099-1234'}]}}

class Integrity(unittest.TestCase):
    def test_identical(self):
        r=assess(bom(),bom())
        self.assertEqual(r.blocked(),0)
        self.assertEqual(r.counts()['integrity']['checked'],1)
    def test_full_digest_not_short_prefix(self):
        r=assess(bom(),bom(A[:-1]+('1' if A[-1]!='1' else '2')))
        self.assertEqual(r.blocked(),1)
        self.assertEqual(r.rows[0].rule,'CRA-HASH-CHANGED')
        self.assertEqual(r.rows[0].kev,False)
        self.assertEqual(r.grade,'F')
        self.assertIn('SHA-512',r.markdown())
        self.assertNotIn('1 CISA KEV',r.markdown())
    def test_evidence_minimized(self):
        r=assess(bom(),bom(B))
        evidence=r.counts()['integrity']['events'][0]
        self.assertEqual(evidence['algorithm'],'SHA-512')
        self.assertNotEqual(evidence['before'],evidence['after'])
        self.assertIn('alpha@1.2.0',r.markdown())
        s=json.loads(r.sarif())['runs'][0]['results'][0]
        self.assertEqual((s['level'],s['ruleId']),('error','CRA-HASH-CHANGED'))
        self.assertIn('SHA-512',s['message']['text'])
        for full in (A,B):
            self.assertNotIn(full,r.markdown()+r.sarif().decode()+json.dumps(r.counts()))
    def test_missing(self):
        r=assess(bom(),bom(None))
        self.assertEqual((r.blocked(),r.rows[0].rule),(1,'CRA-HASH-MISSING'))
    def test_nested_component(self):
        self.assertEqual(assess(bom(nested=True),bom(B,nested=True)).blocked(),1)
    def test_normalize(self):
        self.assertEqual(assess(bom(),bom(A.upper(),'sha512')).blocked(),0)
    def test_reorder(self):
        left=bom()
        left['components'].append(bom(B,key='pkg:pypi/beta@1.2.0')['components'][0])
        left['components'][-1]['name']='beta'
        right=copy.deepcopy(left)
        right['components'].reverse()
        right['version']=5
        self.assertEqual(assess(left,right).blocked(),0)
    def test_reassigned_hash(self):
        x=bom();y=bom(B)
        for d,v in ((x,B),(y,A)):
            e=bom(v,key='pkg:pypi/beta@1.2.0')['components'][0]
            e['name']='beta';d['components'].append(e)
        self.assertEqual(assess(x,y).blocked(),2)
    def test_replaced_version_needs_review(self):
        n=bom(B,key='pkg:pypi/alpha@1.2.1')
        n['components'][0]['version']='1.2.1'
        r=assess(bom(),n)
        self.assertEqual((r.rows[0].rule,r.blocked()),('CRA-HASH-MISSING',1))
    def test_unsupported_or_bad(self):
        for alg,v in [('sha256','not-a-digest'),('sha512',S),('unknown',A),('SHA-256','z'*64)]:
            with self.subTest(alg=alg),self.assertRaises(ValueError):
                assess(bom(),bom(v,alg))
    def test_duplicate_algo(self):
        x=bom()
        x['components'][0]['hashes'].append({'alg':'sha512','content':B})
        with self.assertRaises(ValueError):assess(bom(),x)
    def test_ambiguous_component(self):
        x=bom()
        x['components'].append(bom(B)['components'][0])
        with self.assertRaises(ValueError):assess(bom(),x)
    def test_corrupt_baseline(self):
        pins=scanner.pins(source(bom()))
        for bad in ({},None,{**pins,'unknown':0},{**pins,'manifests':{}}):
            with self.assertRaises((ValueError,TypeError)):scanner.compare(source(bom()),bad)
    def test_empty_baseline(self):
        with self.assertRaises(ValueError):scanner.pins(source(bom(None)))
    def test_no_self_baseline(self):
        f=source(bom(B));r=scanner.review(f,False,snapshot(f),25)
        self.assertEqual(r.counts()['integrity']['status'],'not_checked')
        self.assertEqual(r.blocked(),0)
    def test_current_sha_binding_preserved(self):
        f=source(bom(B));j=snapshot(source(bom()))
        j['component_pins']=scanner.pins(source(bom()))
        with self.assertRaises(ValueError):scanner.review(f,False,j,25)
    def test_no_advisory_needed(self):
        f=source(bom(B));j=snapshot(f)
        j['component_pins']=scanner.pins(source(bom()))
        r=scanner.review(f,False,j,25)
        self.assertEqual(r.counts()['rules'],{'CRA-HASH-CHANGED':1})
        self.assertEqual(r.blocked(),1)
    def test_npm_all_versions(self):
        for ver in (1,2,3):
            with self.subTest(ver=ver):
                self.assertEqual(assess(lock(A,ver),lock(B,ver),'package-lock.json').blocked(),1)
                self.assertEqual(assess(lock(A,ver),lock(A,ver),'package-lock.json').blocked(),0)
    def test_npm_bad_integrity(self):
        x=lock(A);next(iter(x['packages'].values()))['integrity']='sha512-!!!'
        with self.assertRaises(ValueError):assess(lock(A),x,'package-lock.json')
    def test_pip_alternatives(self):
        a=('alpha==1.2.0 \\\n  --hash=sha512:'+A+' --hash=sha512:'+B+'\n').encode()
        b=('alpha==1.2.0 --hash=sha512:'+B+' --hash=sha512:'+A+'\n').encode()
        c=('alpha==1.2.0 --hash=sha512:'+A+'\n').encode()
        self.assertEqual(assess(a,b,'requirements.txt').blocked(),0)
        self.assertEqual(assess(a,c,'requirements.txt').blocked(),1)
        self.assertEqual(scanner.coordinates(source(a,'requirements.txt')['requirements.txt'])[0].purl,PURL)
    def test_no_unsafe_pip_options(self):
        for bad in ('--index-url local','--hash=sha512:x','--trusted-host local','--hash=foo:'+A):
            with self.assertRaises(ValueError):
                scanner.pins(source(('alpha==1.2.0 '+bad).encode(),'requirements.txt'))
    def test_binding_by_manifest(self):
        two={**source(bom(),'a/bom.json'),**source(bom(B),'b/bom.json')}
        swapped={**source(bom(B),'a/bom.json'),**source(bom(),'b/bom.json')}
        self.assertEqual(scanner.compare(swapped,scanner.pins(two)).blocked(),2)

if __name__=='__main__':
    with patch('socket.socket',side_effect=AssertionError('offline')):
        unittest.main()
