import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import assessment as a, intelligence as i, ics_mapper as m
from catalog import offline_index

class IntegrationTests(unittest.TestCase):
    def test_acl_hygiene(self):
        r=a.acl_hygiene('ip access-list extended OT\n 10 permit ip any any\n 20 deny tcp any any eq 23\n 30 deny tcp any any eq 23','Cisco IOS / IOS-XE')
        self.assertEqual({x['title'] for x in r},{'Broad ACL permit','Exact duplicate ACL rule','Potentially shadowed ACL rule'})
        s='\n'.join('set rulebase security rules example '+k+' '+v for k,v in [('from','any'),('to','any'),('source','any'),('destination','any'),('application','any'),('service','any'),('action','allow')]);self.assertEqual(a.acl_hygiene(s,'Palo Alto set')[0]['title'],'Broad Palo Alto allow rule');self.assertFalse(a.acl_hygiene(s+'\nset rulebase security rules example disabled yes','Palo Alto set'))
    def test_drift(self):
        r=a.drift('transport input ssh','transport input telnet');self.assertIn('-transport input ssh',r['diff']);self.assertIn('+transport input telnet',r['diff']);self.assertNotEqual(r['baseline_sha256'],r['current_sha256'])
    def test_csaf(self):
        with tempfile.TemporaryDirectory() as d, patch.object(i,'DB',Path(d)/'test.db'):
            data={'document':{'tracking':{'id':'SYNTHETIC','version':'1'},'publisher':{'name':'Fixture'}},'vulnerabilities':[{'cve':'CVE-2025-12345','title':'Fixture','product_status':{'known_affected':['sample']}}]}
            meta=i.ingest('csaf',json.dumps(data).encode());self.assertIn('verification',meta['attribution']);self.assertEqual(i.search('csaf','Fixture')[0]['type'],'CSAF candidate');self.assertIn('Unvalidated',i.enrich(['CVE-2025-12345'])['records']['CVE-2025-12345']['csaf']['validation'])
            with self.assertRaises(ValueError):i.ingest('csaf',b'{}')
            self.assertEqual(i.status()['csaf']['sha256'],meta['sha256'])
    def test_navigator_roundtrip(self):
        x=offline_index();h=m.map_text('Port scan detected.',x);h['T0846.001']['status']='Confirmed';layer=m.navigator_layer(h,x);r=m.navigator_import(layer,x);self.assertEqual(r['T0846.001']['status'],'Candidate');self.assertEqual(r['T0846.001']['evidence_type'],'mentioned');self.assertEqual(r['T0846.001']['score'],h['T0846.001']['score']);
        with self.assertRaises(ValueError):m.navigator_import({**layer,'domain':'enterprise-attack'},x)
        with self.assertRaises(ValueError):m.navigator_import({**layer,'versions':{'layer':'4.4'}},x)
if __name__=='__main__':unittest.main()

class ProvenanceTests(unittest.TestCase):
    def test_export_metadata(self):
        import provenance,excel_report,workspace,io,zipfile
        x=offline_index(); p=provenance.build(x,{'kev':{'version':'fixture','sha256':'abc'}},'Analyst A',[])
        self.assertEqual(p['tool_version'],'3.1');self.assertEqual(len(p['catalog_sha256']),64);self.assertEqual(p['datasets']['kev']['sha256'],'abc')
        b=excel_report.project_xlsx({'name':'Demo','body':workspace.blank(),'provenance':p},x)
        with zipfile.ZipFile(io.BytesIO(b)) as z:
            self.assertIn(b'Analyst A',z.read('xl/worksheets/sheet1.xml'));self.assertIn(b'abc',z.read('xl/worksheets/sheet1.xml'))
        h=m.literal_map('Port scan detected.',x)['T0846.001'];self.assertEqual(h['catalog_sha256'],p['catalog_sha256'])
