import csv, io, json, os, pathlib, re, sqlite3, subprocess, sys, tempfile, unittest
from contextlib import closing
from http.client import HTTPConnection
from unittest.mock import patch
from urllib.request import Request
from xml.etree import ElementTree as ET
import security, workspace, intelligence, advanced, excel_report, ics_mapper
from catalog import offline_index

class SecurityTests(unittest.TestCase):
    def test_text_and_worker(self):
        with self.assertRaises(ValueError): security.bounded_text('x'*(security.MAX_LINE+1))
        self.assertIn('T0846.001',ics_mapper.isolated_map('Unexpected port scan detected.',offline_index()))
        with self.assertRaises(ValueError): ics_mapper.isolated_map('port scan',offline_index(),timeout=.0001)
        self.assertFalse(ics_mapper.literal_map('aaaa!',offline_index(),rules=[{'phrase':'(a+)+$','technique':'T0846.001'}]))
    def test_decode(self):
        self.assertEqual(security.decode_text('log é'.encode('utf-16')),'log é')
        self.assertEqual(security.decode_text(b'log \xe9'),'log é')
        self.assertEqual(security.decode_text(b'\xef\xbb\xbflog'),'log')
    def test_redirects(self):
        for u in ['http://raw.githubusercontent.com/a','https://127.0.0.1/','https://raw.githubusercontent.com.evil.test/','https://evil@raw.githubusercontent.com/','https://www.cisa.gov:444/']:
            with self.assertRaises(ValueError): security.checked_url(u)
        self.assertEqual(security.checked_url('https://www.cisa.gov/feed'),'https://www.cisa.gov/feed')
        with self.assertRaises(ValueError): security.Redirects().redirect_request(Request('https://www.cisa.gov/feed'),None,302,'',{},'https://evil.test/feed')
    def test_migration_permissions_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            p=pathlib.Path(folder)/'old.db'
            with closing(sqlite3.connect(p)) as c, c:
                c.execute('CREATE TABLE projects(id TEXT PRIMARY KEY,name TEXT NOT NULL,updated TEXT NOT NULL,body TEXT NOT NULL,revision INTEGER NOT NULL)')
                c.execute('INSERT INTO projects VALUES(?,?,?,?,?)',('id','Old','now','{}',1))
            with patch.object(workspace,'DB',p):
                self.assertEqual(workspace.project_get('id')['name'],'Old')
                with workspace.db() as c:
                    self.assertEqual(c.execute('PRAGMA user_version').fetchone()[0],1)
                    self.assertEqual(c.execute('PRAGMA foreign_keys').fetchone()[0],1)
                    self.assertEqual(c.execute('PRAGMA journal_mode').fetchone()[0],'wal')
            with closing(sqlite3.connect(p.with_name('old.db.pre-v1.bak'))) as c: self.assertEqual(c.execute('SELECT name FROM projects').fetchone()[0],'Old')
            if os.name!='nt':
                self.assertEqual(p.stat().st_mode&0o777,0o600)
                link=p.with_name('link');link.symlink_to(p)
                with self.assertRaises(ValueError): security.private_path(link)
            with self.assertRaises(ValueError): security.private_path(pathlib.Path(folder)/'..'/'bad')
    def test_timestamps_and_identity(self):
        with self.assertRaises(ValueError): workspace.parse_events('Nov 29 10:30:00 switch test','Plain text / syslog')
        r=workspace.parse_events('Nov 29 10:30:00 switch test','Plain text / syslog',2026,'-06:00')[0]
        self.assertEqual(r['utc'],'2026-11-29T16:30:00+00:00'); self.assertIn('switch test',r['original'])
        a=workspace.normalize_asset({'ip':'2001:0db8:0::1','mac':'AABB.CCDD.EEFF','hostname':'PLC.Example.'})
        self.assertEqual(a,{'ip':'2001:db8::1','mac':'aa:bb:cc:dd:ee:ff','hostname':'plc.example'})
    def test_xml_cells(self):
        for s in ['<img onerror="x">','\x00\ud800','x'*40000,'😀'*20000,'_x0000_']:
            x=ET.fromstring(excel_report.sheet([['Header'],[s]])); t=x.find('.//{'+excel_report.NS+'}c[@r="A2"]/{'+excel_report.NS+'}is/{'+excel_report.NS+'}t').text
            self.assertLessEqual(len(t.encode('utf-16-le'))//2,32767)
        self.assertIn('Candidate asset',excel_report.FIELDS['Vulnerabilities'][1])
    def test_bad_backup_uniform(self):
        for d in [{'format':'bad'},{'format':'ics-encrypted-backup-1','salt':'!'}]:
            with self.assertRaisesRegex(ValueError,'Backup decryption failed'): advanced.decrypt(d,'long-test-password')

class HTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p=subprocess.Popen([sys.executable,str(pathlib.Path(__file__).with_name('ics_mapper.py')),'--no-browser'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        line=cls.p.stdout.readline(); m=re.search(r'127\.0\.0\.1:(\d+)',line)
        if not m: cls.p.kill(); raise RuntimeError('Server failed: '+line)
        cls.port=int(m[1]); cls.origin=f'http://127.0.0.1:{cls.port}'
        _,_,app=cls.request('GET','/app.js'); cls.token=re.search(r"TOKEN='([^']+)'",app.decode())[1]
    @classmethod
    def tearDownClass(cls): cls.p.terminate(); cls.p.wait(timeout=10); cls.p.stdout.close(); cls.p.stderr.close()
    @classmethod
    def request(cls,method,path,body=None,headers=None):
        c=HTTPConnection('127.0.0.1',cls.port,timeout=5)
        try:
            c.request(method,path,body=body,headers=headers or {}); r=c.getresponse(); return r.status,dict(r.getheaders()),r.read()
        finally: c.close()
    def test_headers(self):
        status,h,b=self.request('GET','/'); self.assertEqual(status,200); self.assertIn("script-src 'self'",h['Content-Security-Policy']); self.assertNotIn('<script>',b.decode()); self.assertNotIn(self.token,b.decode()); self.assertEqual(h['Cross-Origin-Resource-Policy'],'same-origin')
        self.assertEqual(self.request('GET','/',headers={'Host':'evil.test'})[0],403)
        self.assertEqual(self.request('GET','/api/index',headers={'Origin':'https://evil.test'})[0],403)
    def test_post_token_origin_body(self):
        headers={'X-Mapper-Token':self.token,'Origin':self.origin,'Content-Type':'application/json'}
        for bad in [{},{'Origin':self.origin},{'X-Mapper-Token':self.token},{**headers,'Origin':'null'},{**headers,'Origin':'https://evil.test'}]: self.assertEqual(self.request('POST','/api/map','{}',bad)[0],403)
        self.assertEqual(self.request('POST','/api/map?token='+self.token,'{}',{'Origin':self.origin})[0],403)
        self.assertEqual(self.request('POST','/api/map','',dict(headers,**{'Content-Length':'20000001'}))[0],413)
        self.assertEqual(self.request('POST','/api/map','{}',headers)[0],400)
        status,_,raw=self.request('POST','/api/map',json.dumps({'text':'port scan detected'}),headers); self.assertEqual(status,200); self.assertIn('T0846.001',json.loads(raw))
    def test_demo_endpoint(self):
        headers={'X-Mapper-Token':self.token,'Origin':self.origin,'Content-Type':'application/json'}
        for name in ics_mapper.DEMO_PROJECTS:
            data=json.dumps({'name':name})
            self.assertEqual(self.request('POST','/api/demo-project',data,{'Origin':self.origin})[0],403)
            status,_,raw=self.request('POST','/api/demo-project',data,headers)
            self.assertEqual(status,200); self.assertEqual(json.loads(raw),ics_mapper.demo_project(name))
        self.assertEqual(self.request('POST','/api/demo-project',json.dumps({'name':'../LICENSE'}),headers)[0],400)

    def test_static_allowlist(self):
        self.assertEqual(self.request('GET','/../workspace.sqlite3')[0],404)
        self.assertEqual(self.request('GET','/workspace.sqlite3')[0],404)

if __name__=='__main__': unittest.main()
