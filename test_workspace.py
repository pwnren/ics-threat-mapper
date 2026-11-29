import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import workspace as w
class WorkspaceTests(unittest.TestCase):
    def test_roundtrip_and_revision(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(w,'DB',Path(folder)/'test.db'):
            body=w.blank(); body['assets']=[{'name':'PLC','level':'1'}]
            p=w.project_save({'name':'Test','body':body}); self.assertEqual(p['revision'],1)
            self.assertEqual(w.project_get(p['id'])['body']['assets'],body['assets'])
            self.assertEqual(len(w.project_list()),1)
            p=w.project_save({'id':p['id'],'revision':1,'name':'Updated','body':body}); self.assertEqual(p['revision'],2)
            with self.assertRaises(ValueError): w.project_save({'id':p['id'],'revision':1,'name':'Stale','body':body})
    def test_evidence(self):
        self.assertEqual(w.evidence('abc','test')['sha256'],'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
    def test_assessment(self):
        body=w.blank();body['assets']=[{'name':'A','level':'4','zone':'IT','ip':'192.0.2.1','subnet':'192.0.2.0/24'},{'name':'B','level':'1','zone':'OT'}];body['flows']=[{'source':'A','destination':'B','protocol':'Modbus TCP','status':'Observed allowed'}];body['policies']=[{'source':'IT','destination':'OT','protocol':'Any','decision':'Deny'}]
        self.assertEqual({f['title'] for f in w.assess(body)},{'Observed flow contradicts declared deny','Direct business-to-control flow'})
        body['flows'][0]['status']='Observed blocked';self.assertEqual(w.assess(body),[])
    def test_csv(self):
        r=w.parse_events('timestamp,src,dst,dst_port,action,message\n2026-01-01,192.0.2.1,192.0.2.2,502,allow,example','CSV')[0];self.assertEqual(r['protocol'],'Modbus TCP (port hint only)');self.assertEqual(r['source'],'192.0.2.1')
    def test_jsonlines(self):
        self.assertEqual(w.parse_events('{"src_ip":"a","dest_ip":"b","event_type":"alert"}','JSON lines')[0]['destination'],'b')
    def test_config(self):
        r=w.config_review('snmp-server community SENSITIVE RW\ntransport input telnet\nip http server','Cisco IOS / IOS-XE');self.assertEqual(len(r),3);self.assertNotIn('SENSITIVE',json.dumps(r))
        self.assertEqual(len(w.config_review('set rulebase security rules demo application any','Palo Alto set')),1)
    def test_risk(self):
        self.assertEqual(w.risk(dict(safety=5,availability=5,integrity=5,exposure=5,weakness=5)),(100,'Critical'))
if __name__=='__main__':unittest.main()
