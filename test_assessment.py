import tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import assessment as a, workspace as w, advanced

class AssessmentTests(unittest.TestCase):
    def test_lint(self):
        body=w.blank(); body['assets']=[{'name':'PLC A','site':'Site1','zone':'Control','level':'1','vrf':'ot','ip':'2001:db8::1'},{'name':'PLC B','site':'site1','zone':'Control','level':'1','vrf':'OT','ip':'2001:0db8::1'},{'name':'PLC C','site':'Site2','vrf':'OT','ip':'2001:db8::1'}]; body['flows']=[{'source':'PLC A','destination':'missing'}]; body['findings']=[{'title':'No owner'}]
        results=a.lint(body); titles={x['title'] for x in results}; self.assertTrue({'Missing zone or Purdue level','Duplicate IP within site / VRF','Duplicate asset identity','Zone without policy','Unknown or ambiguous flow endpoint','Finding without owner'}<=titles); self.assertEqual(sum(x['title']=='Duplicate IP within site / VRF' for x in results),1)
    def test_security_levels(self):
        r=a.levels({'zones':[{'name':'A','slt':'3','sla':'1','sl_evidence':'Reviewed'},{'name':'B','slt':'2','sla':'2'}],'policies':[{'source':'A','destination':'B','slt':'2','sla':'3','sl_evidence':'Reviewed'}]});self.assertEqual([x['status'] for x in r],['Gap','Unvalidated','Recorded target met']);self.assertEqual(r[0]['gap'],'2')
    def test_paths(self):
        assets=[{'name':'IT','level':'4'},{'name':'DMZ','level':'3.5'},{'name':'OT','level':'3'},{'name':'PLC','level':'1','criticality':'Critical'}]
        def f(x,y,s='Observed allowed'): return {'source':x,'destination':y,'status':s}
        b={'assets':assets,'flows':[f('IT','DMZ'),f('DMZ','OT'),f('OT','PLC'),f('PLC','IT','Observed blocked')]}
        r=a.paths(b); self.assertFalse(any('bypass' in x['title'] for x in r)); self.assertTrue(any('crown-jewel' in x['title'] for x in r)); b['flows'] += [f('IT','OT'),f('PLC','IT')];r=a.paths(b); self.assertTrue(any(x['reference']=='IT → OT → PLC' for x in r)); self.assertTrue(any('control-to-enterprise' in x['title'] for x in r))
    def test_risk(self):
        r=a.prioritize({'criticality':5,'safety':5,'exposure':5,'kev':'Unknown','epss':None});self.assertEqual(r['score'],100);self.assertEqual(r['unknown'],['kev','epss']);self.assertTrue(r['safety_override']);self.assertEqual(a.prioritize({'criticality':1,'safety':1,'exposure':1,'kev':'Listed','epss':0.5})['score'],15)
        with self.assertRaises(ValueError): a.prioritize({'criticality':0,'safety':5,'exposure':5})
    def test_snapshots(self):
        with tempfile.TemporaryDirectory() as d, patch.object(w,'DB',Path(d)/'db.sqlite'):
            p=w.project_save({'name':'Example','body':w.blank()}); sid=w.snapshot_create(p['id'],1,'Before')['id']; body=p['body'];body['assets']=[{'name':'PLC'}]; p=w.project_save({'id':p['id'],'revision':1,'name':'Example','body':body}); old=w.snapshot_get(p['id'],sid);self.assertEqual(old['assets'],[]);self.assertEqual(len(w.snapshots(p['id'])),1);self.assertEqual([r['action'] for r in w.audit_list(p['id'])],['Project saved','Snapshot created','Project saved']);self.assertEqual(next(x for x in advanced.compare(old,p['body']) if x['section']=='assets')['added'],1)
            with self.assertRaises(ValueError): w.snapshot_create(p['id'],1,'Stale')
            with self.assertRaises(ValueError): w.snapshot_get('other',sid)
if __name__=='__main__': unittest.main()
