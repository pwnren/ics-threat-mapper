"""Passive project storage and assessment helpers. No network/device operations."""
import security
import csv, hashlib, io, ipaddress, json, re, sqlite3, uuid
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from pathlib import Path
DB=Path(__file__).with_name('workspace.sqlite3')
LEVELS=['0','1','2','3','3.5','4','5','Unknown']
KINDS={'assets','flows','policies','coverage','findings','tasks','rules','events','controls','vulnerabilities','evidence','intel_links','asset_techniques','zones'}
PROTOCOLS={'Modbus TCP':502,'EtherNet/IP':44818,'DNP3':20000,'OPC UA':4840,'S7comm':102,'IEC 60870-5-104':2404,'BACnet/IP':47808,'MQTT':1883,'SSH':22,'RDP':3389,'HTTPS':443,'DNS':53}

def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
def blank(): return {**{k:[] for k in KINDS},'hits':{},'dataset':'','version':'','analyst':''}
class ClosingConnection(sqlite3.Connection):
    def __exit__(self,*args):
        try: return super().__exit__(*args)
        finally: self.close()
def db():
    return security.connect(DB,'CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY, name TEXT NOT NULL, updated TEXT NOT NULL, body TEXT NOT NULL, revision INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS snapshots(id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id), revision INTEGER NOT NULL, label TEXT NOT NULL, created TEXT NOT NULL, body TEXT NOT NULL); CREATE INDEX IF NOT EXISTS snapshot_project ON snapshots(project_id,created); CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,project_id TEXT NOT NULL REFERENCES projects(id),created TEXT NOT NULL,action TEXT NOT NULL,revision INTEGER NOT NULL); CREATE INDEX IF NOT EXISTS audit_project ON audit(project_id,id)',ClosingConnection)

def project_list():
    with db() as c: return [{'id':i,'name':n,'updated':u,'revision':r} for i,n,u,r in c.execute('SELECT id,name,updated,revision FROM projects ORDER BY updated DESC')]
def project_get(pid):
    with db() as c: row=c.execute('SELECT name,updated,body,revision FROM projects WHERE id=?',(pid,)).fetchone()
    if not row: raise ValueError('Project not found.')
    return dict(id=pid,name=row[0],updated=row[1],body=json.loads(row[2]),revision=row[3])
def project_save(d):
    name=d.get('name','').strip(); body=d['body']; pid=d.get('id') or str(uuid.uuid4()); rev=d.get('revision',0)
    if not name or len(name)>120 or not isinstance(body,dict): raise ValueError('Invalid project name or data.')
    if set(body)-set(blank()): raise ValueError('Unrecognized project fields.')
    for k in KINDS:
        rows=body.get(k,[])
        if not isinstance(rows,list) or len(rows)>5000 or any(not isinstance(r,dict) or any(not isinstance(v,str) or len(v)>200000 for v in r.values()) for r in rows): raise ValueError('Invalid records in '+k)
    if not isinstance(body.get('analyst',''),str) or len(body.get('analyst',''))>120: raise ValueError('Analyst name must be at most 120 characters.')
    if not isinstance(body.get('hits',{}),dict): raise ValueError('Invalid technique mappings.')
    body={**body,'assets':[normalize_asset(a) for a in body.get('assets',[])]}
    for rule in body.get('rules',[]):
        if not 3<=len(rule.get('phrase',''))<=200 or not re.fullmatch(r'T\d{4}(?:\.\d{3})?',rule.get('technique','')): raise ValueError('Custom rules require a literal phrase (3–200 characters) and technique ID.')
        if rule.get('proximity') and (not rule['proximity'].isdigit() or not 1<=int(rule['proximity'])<=1000): raise ValueError('Custom rule proximity must be 1–1000 characters.')
    raw=json.dumps({**blank(),**body},ensure_ascii=False,allow_nan=False)
    if len(raw.encode())>8_000_000: raise ValueError('Project exceeds 8 MB.')
    with db() as c:
        c.execute('BEGIN IMMEDIATE'); old=c.execute('SELECT revision FROM projects WHERE id=?',(pid,)).fetchone()
        if old and old[0]!=rev: raise ValueError('Project changed elsewhere; reload before saving.')
        if not old and rev: raise ValueError('Project no longer exists.')
        c.execute('INSERT INTO projects VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,updated=excluded.updated,body=excluded.body,revision=excluded.revision',(pid,name,now(),raw,rev+1))
        c.execute('INSERT INTO audit(project_id,created,action,revision) VALUES(?,?,?,?)',(pid,now(),'Project saved',rev+1))
    return project_get(pid)
def evidence(text,source):
    if not isinstance(text,str) or len(text)>200000: raise ValueError('Evidence limit: 200,000 characters.')
    return {'source':str(source)[:200],'timestamp':now(),'sha256':hashlib.sha256(text.encode()).hexdigest(),'text':text}
def risk(d):
    vals=[int(d[k]) for k in ('safety','availability','integrity','exposure','weakness')]
    if any(v<1 or v>5 for v in vals): raise ValueError('Risk inputs must be 1–5.')
    score=round(sum(v*w for v,w in zip(vals,[30,25,20,15,10]))/5)
    return score, 'Critical' if score>=80 else 'High' if score>=60 else 'Medium' if score>=40 else 'Low'
def assess(body):
    assets={a.get('name'):a for a in body.get('assets',[])}; policies=body.get('policies',[]); out=[]
    def finding(title,detail,ref,priority='Review'):
        out.append({'title':title,'detail':detail,'reference':ref,'priority':priority})
    seen=set()
    for a in body.get('assets',[]):
        name=a.get('name',''); ip=a.get('ip',''); subnet=a.get('subnet','')
        if name in seen: finding('Duplicate asset name',name,name)
        seen.add(name)
        if ip:
            try:
                address=ipaddress.ip_address(ip)
                if subnet and address not in ipaddress.ip_network(subnet,strict=False): finding('Asset outside declared subnet',ip+' not in '+subnet,name)
            except ValueError: finding('Invalid IP/subnet',ip+' / '+subnet,name)
        if not a.get('zone') or a.get('level','Unknown')=='Unknown': finding('Missing zone or level','Document intended placement.',name)
    for f in body.get('flows',[]):
        src,dst=f.get('source',''),f.get('destination',''); proto=f.get('protocol',''); ref=src+' → '+dst+' / '+proto
        a,b=assets.get(src),assets.get(dst)
        if not a or not b: finding('Unresolved flow endpoint','Import or identify both assets.',ref); continue
        za,zb=a.get('zone',''),b.get('zone','')
        if not za or not zb: finding('Unknown flow zone','Assign zones before assessment.',ref); continue
        if za==zb: continue
        matches=[p for p in policies if p.get('source')==za and p.get('destination')==zb and p.get('protocol','').casefold() in (proto.casefold(),'any')]
        decisions={p.get('decision') for p in matches}
        if len(decisions)>1: finding('Conflicting declared policy','Both allow and deny are recorded.',ref)
        elif 'Deny' in decisions and f.get('status')=='Observed allowed': finding('Observed flow contradicts declared deny','Validate enforcement and evidence.',ref,'High')
        elif not decisions: finding('Cross-zone flow without documented policy','Not proof of actual firewall exposure.',ref)
        if f.get('status')=='Observed allowed' and a.get('level') in ('4','5') and b.get('level') in ('0','1','2'): finding('Direct business-to-control flow','Review bypass of intended OT boundary.',ref,'High')
    return out

def parse_events(text,kind,year=None,tz=None):
    security.bounded_text(text)
    if kind=='CSV': rows=list(csv.DictReader(io.StringIO(text)))
    elif kind=='JSON lines': rows=[json.loads(l) for l in text.splitlines() if l.strip()]
    elif kind=='Plain text / syslog': rows=[{'message':l} for l in text.splitlines() if l.strip()]
    else: raise ValueError('Unsupported log format.')
    if len(rows)>2000: raise ValueError('Import at most 2,000 records.')
    result=[]
    for r in rows:
        if not isinstance(r,dict): raise ValueError('Expected objects.')
        r={str(k).lower():v for k,v in r.items() if k is not None}
        def pick(*keys): return next((str(r[k])[:2000] for k in keys if r.get(k) not in (None,'')),'')
        msg=pick('message','msg','description','event','threat','_raw') or json.dumps(r,ensure_ascii=False)[:2000]
        ts=pick('timestamp','time','receive_time','generated_time','@timestamp','ts')
        if not ts:
            m=re.match(r'^<?(?:\d{1,3}>)?\s*(?:\d{4}-\d\d-\d\d[T ][\d:.+-]+Z?|[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)',msg)
            ts=m.group().strip() if m else ''
        src=pick('src','source','src_ip','source address','id.orig_h'); dst=pick('dst','destination','dest_ip','destination address','id.resp_h'); port=pick('dest_port','dst_port','dport','id.resp_p','destination port'); protocol=pick('app','application','protocol','proto','service')
        hint=next((p for p,n in PROTOCOLS.items() if str(n)==port),'')
        utc=timestamp_utc(ts,year,tz)
        result.append({'timestamp':ts,'utc':utc,'original':json.dumps(r,ensure_ascii=False) if kind!='Plain text / syslog' else msg,'source':src,'destination':dst,'protocol':protocol or (hint+' (port hint only)' if hint else ''),'action':pick('action','decision','event_type'),'message':msg,'format':kind})
    return result

def config_review(text,vendor):
    security.bounded_text(text)
    checks=[(r'^\s*transport input (?:all|telnet(?:\s+ssh)?)\s*$','Telnet permitted by VTY configuration'),(r'^\s*ip http server\s*$','Plain HTTP management enabled'),(r'^\s*snmp-server community\s+\S+\s+RW\b','Read/write SNMP community configured'),(r'^\s*permit ip any any\s*$','Broad IPv4 ACL permit'),(r'^\s*switchport trunk allowed vlan all\s*$','All VLANs explicitly allowed on trunk')]
    if vendor=='Palo Alto set': checks=[(r'^set\s+.*\brules\s+\S+\s+application\s+any\s*$','Rule application is any'),(r'^set\s+.*\brules\s+\S+\s+service\s+any\s*$','Rule service is any'),(r'^set\s+.*\brules\s+\S+\s+source\s+any\s*$','Rule source is any')]
    out=[]
    for i,line in enumerate(text.splitlines(),1):
        for pattern,title in checks:
            if re.search(pattern,line,re.I): out.append({'title':title,'detail':'Potential issue; verify scope and compensating controls. Configuration contents not echoed.','reference':f'{vendor} line {i}','priority':'Review'})
    return out

def asset_import(text):
    security.bounded_text(text,1_000_000)
    reader=csv.DictReader(io.StringIO(text.lstrip('\ufeff')))
    if not reader.fieldnames or 'name' not in reader.fieldnames: raise ValueError('CSV requires name header.')
    allowed=set('name type level zone ip subnet vlan vrf vendor protocol criticality notes hostname mac serial model firmware gateway switchport location owner lifecycle backup safety diagram_x diagram_y site cell crown_jewel'.split())
    out=[]
    for r in reader:
        if len(out)>=5000: raise ValueError('Import at most 5000 assets.')
        row={k:str(v or '').strip()[:2000] for k,v in r.items() if k in allowed}
        if not row.get('name'): continue
        if row.get('level') not in LEVELS: row['level']='Unknown'
        out.append(normalize_asset(row))
    return out


def normalize_asset(row):
    a=dict(row)
    for k in ('ip','gateway','subnet'):
        if a.get(k):
            try: a[k]=str(ipaddress.ip_network(a[k],strict=False) if k=='subnet' else ipaddress.ip_address(a[k]))
            except ValueError: pass  # Preserve invalid input for lint; never silently discard it.
    if a.get('hostname'): a['hostname']=a['hostname'].strip().rstrip('.').lower()
    if a.get('mac'):
        v=re.sub(r'[:.\-]','',a['mac']).lower()
        if re.fullmatch(r'[0-9a-f]{12}',v): a['mac']=':'.join(v[i:i+2] for i in range(0,12,2))
    return a

def timestamp_utc(ts,year=None,tz=None):
    if not ts: return ''
    def zone(value):
        if value in ('UTC','Z'): return timezone.utc
        if re.fullmatch(r'[+-]\d{2}:\d{2}',value or ''):
            h,m=map(int,value[1:].split(':'))
            if h>23 or m>59: raise ValueError('Invalid timezone offset.')
            return timezone((1 if value[0]=='+' else -1)*timedelta(hours=h,minutes=m))
        try: return ZoneInfo(value)
        except (ZoneInfoNotFoundError,TypeError): raise ValueError('Use an IANA timezone or explicit UTC offset (e.g. -06:00).')
    value=re.sub(r'^<?(?:\d{1,3}>)','',ts).strip()
    if re.match(r'^[A-Z][a-z]{2}\s',value):
        if not year or not tz: raise ValueError('Year and timezone are required for yearless syslog timestamps.')
        try: dt=datetime.strptime(str(int(year))+' '+value,'%Y %b %d %H:%M:%S')
        except ValueError: return ''
    else:
        try: dt=datetime.fromisoformat(value.replace('Z','+00:00'))
        except ValueError:
            try: dt=datetime.fromtimestamp(float(value),timezone.utc)
            except (ValueError,OverflowError,OSError): return ''
    if dt.tzinfo is None:
        if not tz: return ''
        z=zone(tz)
        # DST fold/gap cannot be unambiguously inferred. Ask for an explicit offset.
        a=dt.replace(tzinfo=z,fold=0); b=dt.replace(tzinfo=z,fold=1)
        if a.utcoffset()!=b.utcoffset(): raise ValueError('Ambiguous/nonexistent local time; use an explicit UTC offset.')
        dt=a
    return dt.astimezone(timezone.utc).isoformat()


def snapshot_create(pid,revision,label):
    label=str(label).strip()
    if not label or len(label)>120: raise ValueError('Snapshot label must be 1–120 characters.')
    with db() as c:
        c.execute('BEGIN IMMEDIATE'); row=c.execute('SELECT body,revision FROM projects WHERE id=?',(pid,)).fetchone()
        if not row or row[1]!=revision: raise ValueError('Save and reload the current project revision before creating a snapshot.')
        sid=str(uuid.uuid4()); stamp=now()
        c.execute('INSERT INTO snapshots VALUES(?,?,?,?,?,?)',(sid,pid,revision,label,stamp,row[0]))
        c.execute('INSERT INTO audit(project_id,created,action,revision) VALUES(?,?,?,?)',(pid,stamp,'Snapshot created',revision))
    return {'id':sid,'revision':revision,'label':label,'created':stamp}

def snapshots(pid):
    with db() as c: return [dict(id=i,revision=r,label=l,created=t) for i,r,l,t in c.execute('SELECT id,revision,label,created FROM snapshots WHERE project_id=? ORDER BY created DESC,id',(pid,))]

def snapshot_get(pid,sid):
    with db() as c: r=c.execute('SELECT body FROM snapshots WHERE project_id=? AND id=?',(pid,sid)).fetchone()
    if not r: raise ValueError('Snapshot not found.')
    return json.loads(r[0])

def audit_list(pid):
    with db() as c: return [dict(id=i,created=t,action=a,revision=r) for i,t,a,r in c.execute('SELECT id,created,action,revision FROM audit WHERE project_id=? ORDER BY id DESC LIMIT 500',(pid,))]
