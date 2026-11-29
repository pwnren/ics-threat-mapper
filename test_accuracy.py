import json, unittest
from pathlib import Path
from catalog import offline_index
from ics_mapper import map_text,literal_map,navigator_layer

class Accuracy(unittest.TestCase):
    def test_labels_spans_and_score(self):
        text='A port scan was detected. No evidence of DNS tunneling.'
        h=map_text(text,offline_index())['T0846.001'];self.assertEqual(h['confidence'],'Low');self.assertEqual(h['evidence_type'],'observed');self.assertEqual(h['score'],sum(h['score_breakdown'].values()));self.assertTrue(all(text[s['start']:s['end']].lower()=='port scan' for s in h['evidence_spans'])); self.assertNotIn('T0869.001',map_text(text,offline_index()))
        self.assertEqual(map_text('T0846.001',offline_index())['T0846.001']['evidence_type'],'mentioned')
    def test_custom_metadata(self):
        r={'phrase':'write','technique':'T1692.001','protocol':'Modbus','required':'PLC','exclude':'approved maintenance','proximity':'100'}
        for text in ('Modbus write detected on PLC, fc=3','write on PLC, fc=6','Modbus write detected on PLC, fc=6 approved maintenance'):
            self.assertNotIn('T1692.001',literal_map(text,offline_index(),rules=[r]))
        self.assertIn('T1692.001',literal_map('Modbus write detected on PLC, fc=6',offline_index(),rules=[r]))
        self.assertFalse(literal_map('Modbus write detected on PLC, fc=6',offline_index(),rules=[{**r,'suppressed':'Yes'}]))
    def test_navigator_version(self):
        x=offline_index();h=map_text('Port scan detected.',x);layer=navigator_layer(h,x);self.assertEqual(layer['versions']['layer'],'4.5');self.assertEqual(layer['versions']['attack'],'20');self.assertIn('Unvalidated',layer['techniques'][0]['comment']);self.assertIn('T0807',x['legacy_suggestions'])
    def test_corpus(self):
        cases=json.loads(Path(__file__).with_name('samples').joinpath('mapping-corpus.json').read_text());tp=fp=fn=0
        for case in cases:
            predicted=set(map_text(case['text'],offline_index()));expected=set(case['expected']);tp+=len(predicted&expected);fp+=len(predicted-expected);fn+=len(expected-predicted)
        precision=tp/max(1,tp+fp);recall=tp/max(1,tp+fn);print(f'Fixture corpus: {len(cases)} cases, TP={tp} FP={fp} FN={fn}; precision={precision:.3f}, recall={recall:.3f}')
        self.assertGreaterEqual(precision,.90);self.assertGreaterEqual(recall,.90)
if __name__=='__main__': unittest.main()
