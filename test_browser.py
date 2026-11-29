"""Optional Playwright end-to-end tests. Run ICS_BROWSER_TEST=1 python -m unittest test_browser.
Set ICS_BROWSER_BRIDGE=1 for sandboxed browsers unable to reach localhost directly.
Only synthetic test data are used. Real public-feed download is opt-in separately.
"""
import importlib.util, json, os, re, shutil, subprocess, sys, tempfile, unittest
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

@unittest.skipUnless(os.environ.get('ICS_BROWSER_TEST')=='1' and importlib.util.find_spec('playwright'),'Optional browser tests disabled; install Playwright and set ICS_BROWSER_TEST=1')
class BrowserTests(unittest.TestCase):
    def test_workflow(self):
        from playwright.sync_api import sync_playwright
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); source=Path(__file__).parent
            for f in source.iterdir():
                if f.suffix in ('.py','.js','.html','.txt','.md') and f.is_file(): shutil.copy2(f,root/f.name)
            shutil.copytree(source/'samples'/'demo-projects',root/'samples'/'demo-projects')
            # Explicit feed download is tested through its real HTTP endpoint with deterministic synthetic source bytes.
            fixture={'catalogVersion':'browser-fixture','vulnerabilities':[{'cveID':'CVE-2025-12345','vulnerabilityName':'Synthetic fixture'}]}
            (root/'serve_fixture.py').write_text('import security, json, ics_mapper\noriginal=security.download\nsecurity.download=lambda url,limit,timeout=45: '+repr(json.dumps(fixture).encode())+' if url.startswith("https://www.cisa.gov/") else original(url,limit,timeout)\nics_mapper.serve(open_browser=False)\n')
            proc=subprocess.Popen([sys.executable,str(root/'serve_fixture.py')],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                line=proc.stdout.readline();port=int(re.search(r'127\.0\.0\.1:(\d+)',line)[1]);origin=f'http://127.0.0.1:{port}'
                with sync_playwright() as p:
                    exe=os.environ.get('ICS_CHROMIUM') or shutil.which('chromium')
                    browser=p.chromium.launch(headless=True,executable_path=exe,args=['--no-sandbox','--no-proxy-server'])
                    page=browser.new_page(accept_downloads=True);page.set_default_timeout(12000);errors=[];page.on('pageerror',lambda e:errors.append(str(e)));page.on('dialog',lambda d:d.accept())
                    if os.environ.get('ICS_BROWSER_BRIDGE')=='1':
                        def bridge(route):
                            req=route.request;url=urlsplit(req.url)
                            if url.scheme!='http' or url.netloc!=f'127.0.0.1:{port}':return route.abort()
                            conn=HTTPConnection('127.0.0.1',port,timeout=20)
                            try:
                                headers={k:v for k,v in req.all_headers().items() if k.lower() not in ('host','content-length','connection','accept-encoding')};conn.request(req.method,url.path+('?' + url.query if url.query else ''),req.post_data_buffer,headers);r=conn.getresponse();body=r.read();h=dict(r.getheaders());route.fulfill(status=r.status,headers=h,body=body)
                            finally:conn.close()
                        page.route('http://127.0.0.1:'+str(port)+'/**',bridge)
                    page.goto(origin+'/');page.wait_for_function("typeof index !== 'undefined' && index !== null");self.assertEqual(page.locator('#source').inner_text(),'Offline ATT&CK v20-series matrix snapshot • 2026-11-28');page.locator('[data-tab=workspace]').click();page.locator('#wsdemoChoice').select_option('water-treatment');page.locator('#wsdemo').click();page.wait_for_function("ws.assets.length === 17 && document.getElementById('wsname').value.includes('Water')");page.locator('#wsdemoChoice').select_option('electric-substation');page.locator('#wsdemo').click();page.wait_for_function("ws.assets.length === 14 && document.getElementById('wsname').value.includes('Substation')");page.locator('#wsdemoChoice').select_option('steel-mill');page.locator('#wsdemo').click();page.wait_for_function("ws.assets.length === 20 && document.getElementById('wsname').value.includes('Steel') && Object.keys(hits).length > 0")
                    expected={'water-treatment':(17,3,3,3,5,5,6),'electric-substation':(14,2,2,2,4,4,5),'steel-mill':(20,4,4,5,6,6,7)}
                    for slug,counts in expected.items():
                        page.locator('#wsdemoChoice').select_option(slug);page.locator('#wsdemo').click()
                        page.wait_for_function('ws.assets.length === '+str(counts[0]))
                        self.assertEqual(tuple(map(int,page.locator('#wsbody .stat b').all_text_contents()[:7])),counts)
                        self.assertIn('Demo',page.locator('#wsOverviewName').inner_text())
                    page.locator('#wsfile').set_input_files(str(root/'samples'/'demo-projects'/'water-treatment.json'))
                    page.wait_for_function('ws.assets.length === 17');self.assertEqual(tuple(map(int,page.locator('#wsbody .stat b').all_text_contents()[:7])),expected['water-treatment'])
                    page.locator('#wsdemoChoice').select_option('steel-mill');page.locator('#wsdemo').click();page.wait_for_function('ws.assets.length === 20')
                    page.locator('#wssave').click();page.wait_for_function('revision === 1')
                    page.locator('[data-module=assets]').click()
                    self.assertTrue(page.locator('.asset-tablewrap').is_visible())
                    self.assertTrue(page.locator('.asset-tablewrap th').evaluate_all("els => els.every(e => getComputedStyle(e).whiteSpace === 'nowrap')"))
                    self.assertTrue(page.locator('.asset-tablewrap').evaluate("e => e.scrollWidth > e.clientWidth"))
                    page.evaluate("ws.assets.push({name:'Unassigned UI fixture',level:'Unknown'})")
                    page.locator('[data-module=purdue]').click()
                    self.assertEqual(page.locator('.purdue > .panel').count(),7)
                    self.assertNotIn('Level Unknown',page.locator('#wsbody').inner_text())
                    self.assertIn('1 asset awaiting Purdue level assignment',page.locator('#wsbody').inner_text())
                    page.locator('[data-module=diagram]').click()
                    self.assertNotIn('Level Unknown',page.locator('#diagramCanvas').inner_text())
                    self.assertIn('1 asset awaiting Purdue level assignment',page.locator('#wsbody').inner_text())
                    page.evaluate("ws.assets.pop()")
                    page.locator('[data-module=lint]').click();page.locator('#lintRun').click();page.locator('#lintAdd').wait_for()
                    page.locator('[data-module=diagram]').click();
                    # Inject hostile text as a test fixture, not executable DOM, and confirm SVG serialization escapes it.
                    page.evaluate("ws.assets[0].name='<svg onload=alert(1)>'; diagram()")
                    with page.expect_download() as dl:page.locator('#diagramSVG').click()
                    svg=Path(dl.value.path()).read_bytes();ET.fromstring(svg);self.assertIn(b'&lt;svg',svg);self.assertNotIn(b'<svg onload',svg)
                    with page.expect_download() as dl:page.locator('#diagramPNG').click()
                    self.assertTrue(Path(dl.value.path()).read_bytes().startswith(b'\x89PNG\r\n\x1a\n'))
                    page.locator('[data-tab=review]').click()
                    with page.expect_download() as dl:page.locator('#layer').click()
                    layer=json.loads(Path(dl.value.path()).read_text());self.assertEqual(layer['versions']['layer'],'4.5');self.assertEqual(layer['domain'],'ics-attack')
                    f=root/'fixture-layer.json';f.write_text(json.dumps(layer));page.locator('#navFile').set_input_files(str(f));page.wait_for_function("Object.values(hits).length>0 && Object.values(hits).every(h=>h.status==='Candidate' && h.evidence_type==='mentioned')")
                    page.locator('[data-tab=workspace]').click();page.locator('[data-module=feeds]').click();page.locator('#feedKind').select_option('kev');page.locator('#feedRefresh').click();page.wait_for_function("document.getElementById('feedStatus')?.textContent.includes('browser-fixture')")
                    self.assertIn('SHA-256',page.locator('#feedStatus').inner_text());self.assertEqual(errors,[]);browser.close()
            finally:proc.terminate();proc.wait(timeout=10);proc.stdout.close();proc.stderr.close()

@unittest.skipUnless(os.environ.get('ICS_TEST_LIVE')=='1','Explicit live public-feed test disabled')
class LiveFeed(unittest.TestCase):
    def test_public_kev(self):
        import security,intelligence
        raw=security.download(intelligence.SOURCES['kev'],intelligence.LIMIT);b=json.loads(raw);self.assertTrue(b['vulnerabilities'])
