import io, unittest, zipfile
from xml.etree import ElementTree as ET
import excel_report as x
import workspace
from catalog import offline_index

class ExcelReportTests(unittest.TestCase):
    def test_native_workbook(self):
        body=workspace.blank(); body['assets']=[{'name':'=1+1','level':'1','vlan':'001','notes':'A & B < C'}]; body['evidence']=[{'source':'Sample','sha256':'test','text':'EXCLUDED_RAW_CAPTURE'}]
        body['hits']={'T0843':{'score':4,'status':'Confirmed','evidence':['Sample'],'notes':'Review'}}
        data=x.project_xlsx({'name':'Example','body':body},offline_index()); ns={'s':x.NS}
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            self.assertIsNone(z.testzip())
            for name in z.namelist(): ET.fromstring(z.read(name))
            wb=ET.fromstring(z.read('xl/workbook.xml')); self.assertEqual(len(wb.findall('s:sheets/s:sheet',ns)),18)
            assets=ET.fromstring(z.read('xl/worksheets/sheet4.xml')); cell=assets.find(".//s:c[@r='A2']",ns); self.assertEqual(cell.get('t'),'inlineStr'); self.assertEqual(cell.find('s:is/s:t',ns).text,'=1+1'); self.assertIsNone(cell.find('s:f',ns))
            self.assertNotIn(b'EXCLUDED_RAW_CAPTURE',b''.join(z.read(n) for n in z.namelist()))
            self.assertIn(b'Enterprise (Site operations',z.read('xl/worksheets/sheet3.xml'))
            self.assertIn(b'The MITRE Corporation',z.read('xl/worksheets/sheet18.xml'))
    def test_empty_workbook(self):
        self.assertTrue(x.project_xlsx({'name':'Empty','body':workspace.blank()},offline_index()).startswith(b'PK'))
if __name__=='__main__': unittest.main()
