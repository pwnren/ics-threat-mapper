"""Offline fixture tests for the three importable demonstration projects."""
import hashlib,io,json,tempfile,unittest,zipfile
from pathlib import Path
from unittest.mock import patch
import ics_mapper as m,workspace as w,assessment as a,excel_report as e
from catalog import offline_index

class DemoTests(unittest.TestCase):
    def test_project_roundtrip_and_reports(self):
        catalog=offline_index(); technique_sets=[]
        with tempfile.TemporaryDirectory() as td,patch.object(w,'DB',Path(td)/'test.sqlite3'):
            for name in m.DEMO_PROJECTS:
                with self.subTest(name=name):
                    p=m.demo_project(name); b=p['body']; self.assertEqual(p['format'],'ics-threat-project-2'); self.assertEqual(set(b),set(w.blank())); self.assertTrue(all(b[k] for k in w.KINDS)); self.assertEqual({x['level'] for x in b['assets']},set(w.LEVELS)-{'Unknown'})
                    assets={x['name'] for x in b['assets']}; self.assertTrue(all(f['source'] in assets and f['destination'] in assets for f in b['flows'])); self.assertTrue(set(b['hits'])<=set(catalog['techniques'])); self.assertTrue(all(x['technique'] in catalog['techniques'] for x in b['coverage']+b['asset_techniques']+b['rules'])); self.assertTrue(all(x['sha256']==hashlib.sha256(x['text'].encode()).hexdigest() for x in b['evidence'])); self.assertTrue(any(x['status']=='Confirmed' for x in b['hits'].values())); self.assertTrue(any(x['status']=='Candidate' for x in b['hits'].values()))
                    saved=w.project_save({'name':p['name'],'body':b}); self.assertEqual(w.project_get(saved['id']),saved); self.assertEqual(saved['revision'],1); self.assertTrue(w.assess(b)); self.assertTrue(a.paths(b)); self.assertTrue(a.levels(b)); self.assertFalse(a.lint(b)); technique_sets.append(set(b['hits']))
                    with zipfile.ZipFile(io.BytesIO(e.project_xlsx(p,catalog))) as z: self.assertIsNone(z.testzip())
                    layer=m.navigator_layer(b['hits'],catalog); self.assertEqual(layer['domain'],'ics-attack'); self.assertTrue(layer['techniques'])
            self.assertEqual(len(w.project_list()),3)
        self.assertEqual(len({frozenset(t) for t in technique_sets}),3)
    def test_distinct_overview_metrics_and_references(self):
        expected={'steel-mill':(20,4,4,5,6,6,7,7,20),'water-treatment':(17,3,3,3,5,5,6,5,17),'electric-substation':(14,2,2,2,4,4,5,4,14)}
        for slug,counts in expected.items():
            with self.subTest(slug=slug):
                b=m.demo_project(slug)['body']; hits=b['hits']
                actual=(len(b['assets']),sum(h['status']=='Confirmed' for h in hits.values()),sum(r['status']=='Validated' for r in b['coverage']),sum(t['status']!='Complete' for t in b['tasks']),len(b['findings']),len(b['evidence']),len(hits),len(b['tasks']),len(b['flows']))
                self.assertEqual(actual,counts)
                assets={r['name'] for r in b['assets']}; findings={r['title'] for r in b['findings']}; sources={r['source'] for r in b['evidence']}
                self.assertEqual(len(sources),len(b['evidence']))
                self.assertTrue(all(t['finding'] in findings for t in b['tasks']))
                self.assertTrue(all(e['source'] in assets and e['destination'] in assets for e in b['events']))
                self.assertTrue(all(r['asset'] in assets and r['technique'] in hits and r['status']==hits[r['technique']]['status'] for r in b['asset_techniques']))
                self.assertTrue(all(r['asset'] in assets for r in b['vulnerabilities']))
                text='\n\n'.join(r['text'] for r in b['evidence'])
                actual_hits=m.literal_map(text,offline_index(),rules=b['rules'])
                for tid,h in hits.items():
                    self.assertIn(tid,actual_hits);self.assertEqual(h['score'],actual_hits[tid]['score']);self.assertEqual(h['custom_rules_sha256'],actual_hits[tid]['custom_rules_sha256'])
                    self.assertTrue(any(fn in h['notes'] for fn in sources))
                    for span in h['evidence_spans']:
                        self.assertEqual(text[span['context_start']:span['context_start']+len(span['text'])],span['text'])
                import ipaddress
                for asset in b['assets']:
                    if asset.get('ip'):
                        self.assertIn(ipaddress.ip_address(asset['ip']),ipaddress.ip_network(asset['subnet']))

    def test_demo_allowlist(self):
        for name in ['../LICENSE','../../workspace.sqlite3','unknown',None,{},'steel-mill.json']:
            with self.subTest(name=name),self.assertRaises(ValueError): m.demo_project(name)
    def test_version_label(self):
        import provenance
        self.assertEqual(provenance.VERSION,'3.1')
        self.assertNotIn('Hardened Preview',(m.ROOT/'index.html').read_text(encoding='utf-8'))
