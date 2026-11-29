import unittest, tempfile, json, gzip, importlib.util
from unittest.mock import patch
from pathlib import Path
import intelligence as i, advanced as a, workspace as w

def raw(o): return json.dumps(o).encode()
BUNDLE={'objects':[
 {'type':'x-mitre-matrix','id':'matrix--1','name':'Enterprise ATT&CK','x_mitre_domains':['enterprise-attack'],'tactic_refs':['tactic--1']},
 {'type':'x-mitre-tactic','id':'tactic--1','name':'Discovery','x_mitre_shortname':'discovery'},
 {'type':'attack-pattern','id':'attack--1','name':'Network Service Discovery','external_references':[{'source_name':'mitre-attack','external_id':'T1046'}],'kill_chain_phases':[{'phase_name':'discovery'}]},
 {'type':'intrusion-set','id':'group--1','name':'Synthetic group'},
 {'type':'relationship','id':'relationship--1','relationship_type':'uses','source_ref':'group--1','target_ref':'attack--1'},
 {'type':'attack-pattern','id':'attack--2','name':'Revoked item','revoked':True}]}
class V3(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.p=patch.object(i,'DB',Path(self.tmp.name)/'intel.db'); self.p.start()
 def tearDown(self): self.p.stop(); self.tmp.cleanup()
 def test_attack(self):
  i.ingest('enterprise',raw(BUNDLE)); self.assertEqual(i.matrix('enterprise')[0]['techniques'][0]['id'],'T1046'); self.assertEqual(i.detail('enterprise','attack--1')['relationships'][0]['label'],'Synthetic group'); self.assertEqual(len(i.enterprise_map('Network Service Discovery was referenced. T1046')),1); self.assertEqual(i.search('enterprise','Revoked item'),[])
  with self.assertRaises(ValueError): i.ingest('ics',raw(BUNDLE))
  with self.assertRaises(ValueError): i.ingest('enterprise',raw({'objects':[]}))
  self.assertEqual(i.status()['enterprise']['count'],5)
 def test_vulns(self):
  i.ingest('kev',raw({'catalogVersion':'fixture','vulnerabilities':[{'cveID':'CVE-2025-12345','vulnerabilityName':'Synthetic'}]}));i.ingest('epss',gzip.compress(b'#model_version:fixture\ncve,epss,percentile\nCVE-2025-12345,0.5,0.9\n'));i.ingest('nvd',raw({'vulnerabilities':[{'cve':{'id':'CVE-2025-12345','descriptions':[{'lang':'en','value':'Synthetic'}]}}]}));r=i.enrich(['CVE-2025-12345','CVE-2025-54321'])['records'];self.assertEqual(r['CVE-2025-12345']['kev_status'],'Listed');self.assertEqual(r['CVE-2025-12345']['epss']['epss'],'0.5');self.assertEqual(r['CVE-2025-54321']['kev_status'],'Not listed')
 def test_ontology(self):
  i.ingest('d3fend',raw({'@graph':[{'@id':'urn:fixture:1','rdfs:label':[{'@value':'Synthetic defense'}]}]}));self.assertEqual(i.search('d3fend','Synthetic')[0]['label'],'Synthetic defense')
 def test_compare(self):
  old=w.blank();new=w.blank();new['assets']=[{'name':'A'}];r=next(r for r in a.compare(old,new) if r['section']=='assets');self.assertEqual(r['added'],1)
 def test_assets(self):
  r=w.asset_import('name,level,model\nPLC A,1,Example\nHMI,invalid,X\n');self.assertEqual(r[0]['model'],'Example');self.assertEqual(r[1]['level'],'Unknown')
 @unittest.skipUnless(importlib.util.find_spec('cryptography'),'optional crypto not installed')
 def test_crypto(self):
  obj={'name':'Synthetic','body':w.blank()}; password='synthetic-test-passphrase'; b=a.encrypt(obj,password);self.assertNotIn('Synthetic',json.dumps(b));self.assertEqual(a.decrypt(b,password),obj)
  with self.assertRaises(ValueError):a.decrypt(b,'incorrect-password')
if __name__=='__main__': unittest.main()
