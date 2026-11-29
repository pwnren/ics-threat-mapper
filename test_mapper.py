import unittest
from ics_mapper import map_text, navigator_layer, load_index
from catalog import offline_index
from pathlib import Path
class MapperTests(unittest.TestCase):
    def setUp(self): self.x=offline_index()
    def test_catalog(self):
        self.assertEqual(len(self.x['techniques']),104)
        self.assertEqual(len(self.x['tactic_names']),12)
        self.assertEqual(sum('.' not in t for t in self.x['techniques']),78)
    def test_sample(self):
        h=map_text(Path(__file__).with_name('sample.txt').read_text(),self.x)
        self.assertEqual(set(h),{'T0846.001','T1692.001','T1694.001','T0843.002','T0836'})
    def test_negation(self):
        self.assertFalse(map_text('No evidence of loss of safety was found.',self.x))
        self.assertIn('T0846.001',map_text('No evidence of port scan. Later an unexpected port scan was detected.',self.x))
    def test_legacy_id(self): self.assertIn('T1692.001',map_text('t0855',self.x))
    def test_navigator(self):
        h=map_text('T1692.001 and T0836',self.x); h['T0836']['status']='Rejected'; h['T1692.001']['status']='Confirmed'
        layer=navigator_layer(h,self.x); self.assertEqual(layer['domain'],'ics-attack'); self.assertEqual(len(layer['techniques']),2)
        self.assertTrue(all(e['techniqueID']=='T1692.001' for e in layer['techniques']))
if __name__=='__main__': unittest.main()
