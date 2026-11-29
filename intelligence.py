"""Local, explicitly imported intelligence. No asset data is sent to external services."""
import security
import csv, gzip, hashlib, io, json, re, sqlite3, urllib.request
from pathlib import Path
from datetime import datetime, timezone
ROOT=Path(__file__).parent
DB=ROOT/'intelligence.sqlite3'
LIMIT=80_000_000
SOURCES={
 'enterprise':'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json',
 'ics':'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json',
 'kev':'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
 'epss':'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz',
 'd3fend':None,'nvd':None,'csaf':None}
ATTRIBUTION={'enterprise':'MITRE ATT&CK — retain LICENSE-MITRE.txt','ics':'MITRE ATT&CK — retain LICENSE-MITRE.txt','d3fend':'MITRE D3FEND: https://d3fend.mitre.org/tou/ — retain original copyright and license with any copies; additional third-party terms may apply.','kev':'CISA Known Exploited Vulnerabilities Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog','epss':'FIRST EPSS / Empirical Security: https://www.first.org/epss/','nvd':'NIST National Vulnerability Database. This product uses NVD API data but is not endorsed or certified by the NVD. https://nvd.nist.gov/developers/terms-of-use','csaf':'CSAF advisory supplied by the local analyst; consult the original publisher and terms. Product applicability requires verification.'}
CVE=re.compile(r'CVE-\d{4}-\d{4,}',re.I)
class ClosingConnection(sqlite3.Connection):
    def __exit__(self,*args):
        try: return super().__exit__(*args)
        finally: self.close()
def connect():
    return security.connect(DB,'CREATE TABLE IF NOT EXISTS meta(kind TEXT PRIMARY KEY, body TEXT); CREATE TABLE IF NOT EXISTS records(kind TEXT,id TEXT,label TEXT,type TEXT,body TEXT,PRIMARY KEY(kind,id)); CREATE INDEX IF NOT EXISTS kind_type ON records(kind,type)',ClosingConnection)

def decode(raw):
    if raw.startswith(b'\x1f\x8b'):
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as g: raw=g.read(LIMIT+1)
    if len(raw)>LIMIT: raise ValueError('Expanded feed exceeds 80 MB.')
    return raw.decode('utf-8-sig')
def xid(o):
    return next((r.get('external_id','') for r in o.get('external_references',[]) if r.get('source_name','').startswith('mitre-') and r.get('external_id')),'')
def valid(o): return not(o.get('revoked') or o.get('x_mitre_deprecated'))
def ingest(kind,raw,source='Local import'):
    if kind not in SOURCES: raise ValueError('Unknown feed.')
    if len(raw)>LIMIT: raise ValueError('Feed exceeds 80 MB.')
    data=decode(raw); version=''; rows=[]
    def add(id,label,typ,body):
        if id: rows.append((kind,str(id),str(label),typ,json.dumps(body,ensure_ascii=False)))
    if kind in ('enterprise','ics'):
        b=json.loads(data); objs=b['objects']; expected='enterprise-attack' if kind=='enterprise' else 'ics-attack'
        if not any(o.get('type')=='x-mitre-matrix' and valid(o) and (expected in o.get('x_mitre_domains',[]) or kind in o.get('name','').lower()) for o in objs): raise ValueError('Wrong ATT&CK domain.')
        version=next((o.get('x_mitre_version','') for o in objs if o.get('type')=='x-mitre-collection'),'')
        for o in objs:
            if valid(o) and o.get('type') in ('attack-pattern','intrusion-set','campaign','malware','tool','course-of-action','x-mitre-asset','x-mitre-detection-strategy','x-mitre-analytic','x-mitre-data-component','x-mitre-tactic','x-mitre-matrix','relationship'):
                add(o['id'],o.get('name',o.get('relationship_type','')),o['type'],o)
    elif kind=='kev':
        b=json.loads(data); version=b.get('catalogVersion',b.get('dateReleased',''))
        for o in b['vulnerabilities']:
            if CVE.fullmatch(o.get('cveID','')): add(o['cveID'].upper(),o.get('vulnerabilityName',''),'CVE',o)
    elif kind=='epss':
        f=io.StringIO(data); first=f.readline(); version=first.strip() if first.startswith('#') else ''
        if not version: f.seek(0)
        for o in csv.DictReader(f):
            if CVE.fullmatch(o.get('cve','')) and all(0<=float(o[k])<=1 for k in ('epss','percentile')): add(o['cve'].upper(),o['cve'],'CVE',o)
    elif kind=='nvd':
        b=json.loads(data); version=b.get('timestamp','')
        for wrapper in b['vulnerabilities']:
            o=wrapper['cve']; id=o.get('id','')
            if CVE.fullmatch(id): add(id.upper(),next((d['value'] for d in o.get('descriptions',[]) if d.get('lang')=='en'),id)[:200],'CVE',o)
    elif kind=='csaf':
        b=json.loads(data); doc=b.get('document',{}); tracking=doc.get('tracking',{}); version=str(tracking.get('id',''))+' '+str(tracking.get('version',''))
        if not tracking.get('id') or not isinstance(b.get('vulnerabilities'),list): raise ValueError('Expected a CSAF advisory with document tracking and vulnerabilities.')
        for idx,o in enumerate(b['vulnerabilities']):
            cve=o.get('cve',''); add(cve if CVE.fullmatch(cve) else tracking['id']+':'+str(idx),o.get('title',cve or 'Advisory vulnerability'),'CSAF candidate',{'advisory':tracking,'publisher':doc.get('publisher',{}),'vulnerability':o,'product_tree':b.get('product_tree',{}),'validation':'Unvalidated candidate — verify product and firmware applicability.'})
    elif kind=='d3fend':
        b=json.loads(data); graph=b if isinstance(b,list) else b.get('@graph',[])
        for o in graph:
            if not isinstance(o,dict): continue
            id=o.get('@id',''); label=next((v for k,v in o.items() if k.endswith('label')),id)
            if isinstance(label,list): label=next((v.get('@value',str(v)) if isinstance(v,dict) else str(v) for v in label),id)
            if isinstance(label,dict): label=label.get('@value',id)
            add(id,label,'Ontology node',o)
    if not rows: raise ValueError('No supported records; existing dataset retained.')
    meta={'kind':kind,'source':source,'version':str(version),'imported':datetime.now(timezone.utc).isoformat(timespec='seconds'),'sha256':hashlib.sha256(raw).hexdigest(),'count':len({r[1] for r in rows}),'attribution':ATTRIBUTION[kind]}
    with connect() as c:
        c.execute('BEGIN IMMEDIATE'); c.execute('DELETE FROM records WHERE kind=?',(kind,));
        for start in range(0,len(rows),1000): c.executemany('INSERT OR REPLACE INTO records VALUES(?,?,?,?,?)',rows[start:start+1000])
        c.execute('INSERT OR REPLACE INTO meta VALUES(?,?)',(kind,json.dumps(meta)))
    return meta

def refresh(kind):
    url=SOURCES.get(kind)
    if not url: raise ValueError('Use local file import for this source.')
    raw=security.download(url,LIMIT)
    return ingest(kind,raw,url)
def status():
    with connect() as c: return {k:json.loads(v) for k,v in c.execute('SELECT kind,body FROM meta')}
def search(kind,q='',typ=''):
    if kind not in SOURCES: raise ValueError('Unknown feed.')
    q=str(q)[:200]; typ=str(typ)[:100]
    with connect() as c:
        rows=c.execute('SELECT id,label,type,body FROM records WHERE kind=? AND (?=\'\' OR type=?) AND (instr(lower(label),lower(?))>0 OR instr(lower(id),lower(?))>0 OR instr(lower(body),lower(?))>0) ORDER BY label LIMIT 150',(kind,typ,typ,q,q,q)).fetchall()
    return [{'id':i,'label':l,'type':t,'external_id':xid(json.loads(b)) if kind in ('ics','enterprise') else i} for i,l,t,b in rows]
def detail(kind,id):
    with connect() as c:
        r=c.execute('SELECT body FROM records WHERE kind=? AND id=?',(kind,id)).fetchone()
        if not r: raise ValueError('Record unavailable.')
        obj=json.loads(r[0]); rel=[]
        if kind in ('ics','enterprise'):
            for (raw,) in c.execute("SELECT body FROM records WHERE kind=? AND type='relationship' AND instr(body,?)>0",(kind,id)):
                o=json.loads(raw); a,b=o.get('source_ref'),o.get('target_ref')
                if id not in (a,b): continue
                other=b if a==id else a; ref=c.execute('SELECT label,body FROM records WHERE kind=? AND id=?',(kind,other)).fetchone()
                if ref: rel.append({'direction':'outgoing' if a==id else 'incoming','relationship':o.get('relationship_type'),'id':other,'external_id':xid(json.loads(ref[1])),'label':ref[0],'description':o.get('description','')[:1200]})
            # Detection strategies may reference analytics directly rather than via relationship objects.
            for other in obj.get('x_mitre_analytic_refs',[]):
                ref=c.execute('SELECT label,body FROM records WHERE kind=? AND id=?',(kind,other)).fetchone()
                if ref: rel.append({'direction':'outgoing','relationship':'analytic reference','id':other,'external_id':xid(json.loads(ref[1])),'label':ref[0]})
    return {'object':obj,'relationships':rel[:200]}
def matrix(kind):
    if kind not in ('ics','enterprise'): raise ValueError('Select ATT&CK domain.')
    with connect() as c: objs=[json.loads(b) for (b,) in c.execute("SELECT body FROM records WHERE kind=? AND type IN ('attack-pattern','x-mitre-tactic','x-mitre-matrix')",(kind,))]
    by={o['id']:o for o in objs}; m=next((o for o in objs if o['type']=='x-mitre-matrix'),None)
    if not m: return []
    return [{'name':by[t]['name'],'short':by[t]['x_mitre_shortname'],'techniques':sorted([{'id':xid(o),'name':o.get('name',''),'ref':o['id']} for o in objs if o['type']=='attack-pattern' and xid(o) and any(p.get('phase_name')==by[t]['x_mitre_shortname'] for p in o.get('kill_chain_phases',[]))],key=lambda x:x['id'])} for t in m['tactic_refs'] if t in by]
def enrich(cves):
    ids=list(dict.fromkeys(str(x).upper() for x in cves if CVE.fullmatch(str(x))))[:5000]; meta=status(); out={}
    with connect() as c:
        for id in ids:
            d={}
            for kind in ('kev','epss','nvd','csaf'):
                r=c.execute('SELECT body FROM records WHERE kind=? AND id=?',(kind,id)).fetchone()
                if r: d[kind]=json.loads(r[0])
            d['kev_status']='Listed' if 'kev' in d else 'Not listed' if 'kev' in meta else 'Unknown'; out[id]=d
    return {'records':out,'sources':meta}

def enterprise_map(text):
    """Conservative candidates only: explicit IDs and exact multiword names."""
    if not isinstance(text,str) or len(text)>200000: raise ValueError('Text limit 200,000 characters.')
    with connect() as c: objs=[json.loads(b) for (b,) in c.execute("SELECT body FROM records WHERE kind='enterprise' AND type='attack-pattern'")]
    if not objs: raise ValueError('Import Enterprise ATT&CK first.')
    ids=set(re.findall(r'\bT\d{4}(?:\.\d{3})?\b',text.upper())); out=[]
    for o in objs:
        id=xid(o); name=o.get('name',''); reasons=[]
        if not id: continue
        if id in ids: reasons.append('Explicit technique ID')
        if len(name)>=8 and len(name.split())>=2 and re.search(r'(?<!\w)'+re.escape(name)+r'(?!\w)',text,re.I): reasons.append('Exact multiword name')
        if reasons: out.append({'id':id,'name':name,'reasons':'; '.join(reasons),'ref':o['id']})
    return sorted(out,key=lambda r:r['id'])[:300]
