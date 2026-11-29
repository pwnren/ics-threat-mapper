#!/usr/bin/env python3
"""ICS Threat Mapper — local defensive evidence triage. Python 3.11+, stdlib only."""
import argparse, csv, io, json, math, re, secrets, sys, threading, urllib.request, webbrowser, subprocess
from collections import Counter, defaultdict
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import security
import workspace
import excel_report
import intelligence, advanced, assessment, provenance
from catalog import offline_index, TACTICS, slug
ROOT=Path(__file__).resolve().parent
CACHE=ROOT/'ics-attack.json'
DATA_URL='https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json'
MAX=20_000_000
RULES=[
 (r'\bunauthori[sz]ed\s+(?:(?:modbus|dnp3)\s+)?(?:command|write)\b','T1692.001'),
 (r'\b(?:spoofed|falsified|forged)\s+(?:telemetry|reporting messages?)\b','T1692.002'),
 (r'\b(?:port[ -]?scan(?:ning)?|nmap|masscan)\b','T0846.001'),
 (r'\bdefault\s+(?:password|credential)s?\b','T1694.001'),
 (r'\bhardcoded\s+(?:password|credential)s?\b','T1694.002'),
 (r'\b(?:online edit)\b','T0843.002'),(r'\bdownload all\b','T0843.001'),(r'\bprogram append\b','T0843.003'),
 (r'\b(?:logic|program)\s+download\b','T0843'),
 (r'\bchang(?:e|ed|ing)\s+(?:the\s+)?(?:operating\s+)?mode\b','T0858'),
 (r'\b(?:cold|warm)\s+restart\b|\breboot(?:ed)?\s+(?:the\s+)?plc\b','T0816'),
 (r'\b(?:wireshark|tcpdump|packet capture|network sniffing)\b','T0842'),
 (r'\bspear[ -]?phish(?:ing)?\s+attachment\b','T0865'),
 (r'\b(?:rdp|vnc|ssh)\b[^.\n]{0,80}\b(?:historian|hmi|engineering workstation|ews)\b','T0886'),
 (r'\bset[ -]?point\b[^.\n]{0,45}\b(?:changed|modified|altered)\b|\b(?:changed|modified|altered)\s+(?:the\s+)?set[ -]?point\b','T0836'),
 (r'\b(?:unauthori[sz]ed|malicious)\s+firmware\s+(?:update|upload|modification)\b','T1693'),
 (r'\b(?:alarms?\s+(?:were\s+)?(?:suppressed|disabled)|suppressed\s+alarms?)\b','T0878'),
 (r'\b(?:arp poisoning|arp spoofing|man-in-the-middle)\b','T0830'),
 (r'\b(?:broadcast discovery)\b','T0846.002'),(r'\b(?:multicast discovery)\b','T0846.003'),
 (r'\b(?:plc|controller)\s+(?:logic|program)\s+(?:was\s+)?(?:modified|altered)\b','T0889'),
 (r'\b(?:operator|hmi)\s+(?:lost|cannot see)\s+(?:process visibility|telemetry)\b','T0829'),
 (r'\b(?:dns tunneling)\b','T0869.001'),
]
STOP=set('a an and are as at be by for from has have in is it its of on or that the this to was were will with not can may used use using also such into their they which when who been being than then these those other any all each more most adversary adversaries system systems device devices environment control industrial attack technique process ics'.split())
def tokenize(s): return [t for t in re.findall(r'[a-z0-9][a-z0-9/-]+',s.lower()) if t not in STOP and len(t)>2]
def ext(o): return next((r.get('external_id') for r in o.get('external_references',[]) if r.get('external_id') and r.get('source_name') in ('mitre-attack','mitre-ics-attack')),None)
def active(o): return not (o.get('revoked') or o.get('x_mitre_deprecated'))
def build_index(bundle):
    objs=bundle['objects']; by={o['id']:o for o in objs}; tech={}; revoked={}
    matrix=next((o for o in objs if o['type']=='x-mitre-matrix' and ('ics' in o.get('x_mitre_domains',[]) or 'ics-attack' in o.get('x_mitre_domains',[]) or 'ics' in o.get('name','').lower()) and active(o)),None)
    if not matrix: raise ValueError('Not an ICS ATT&CK STIX bundle (ICS matrix missing).')
    names={by[i]['x_mitre_shortname']:by[i]['name'] for i in matrix['tactic_refs'] if i in by and active(by[i])}
    collection=next((o for o in objs if o['type']=='x-mitre-collection'),{})
    for o in objs:
        if o['type']!='attack-pattern' or not active(o): continue
        tid=ext(o)
        if not tid or not re.fullmatch(r'T\d{4}(?:\.\d{3})?',tid): continue
        phases=list(dict.fromkeys(p['phase_name'] for p in o.get('kill_chain_phases',[]) if p['phase_name'] in names))
        tech[tid]={'id':tid,'name':o['name'],'short':o['name'],'desc':o.get('description',''),'tactics':phases,'platforms':o.get('x_mitre_platforms',[]),'mitigations':[],'detections':[]}
    if not tech: raise ValueError('No active ICS techniques found.')
    for o in objs:
        if o['type']!='relationship' or not active(o): continue
        a,b=by.get(o.get('source_ref'),{}),by.get(o.get('target_ref'),{}); aid,bid=ext(a),ext(b); r=o.get('relationship_type')
        if r=='revoked-by' and aid and bid: revoked[aid]=bid
        if bid in tech and active(a) and r in ('mitigates','detects') and a.get('type') in ('course-of-action','x-mitre-detection-strategy'):
            key='mitigations' if r=='mitigates' else 'detections'; item={'id':aid or '', 'name':a.get('name','')}
            if item not in tech[bid][key]: tech[bid][key].append(item)
    for tid,t in tech.items():
        parent=tech.get(tid.split('.')[0]) if '.' in tid else None
        if parent:
            t['name']=parent['short']+': '+t['short']; t['tactics']=t['tactics'] or parent['tactics']
    return {'techniques':tech,'tactic_names':names,'revoked_by':revoked,'version':collection.get('x_mitre_version',''),'source':'Official ICS STIX bundle','legacy_suggestions':offline_index()['legacy_suggestions']}
def load_index():
    if security.private_path(CACHE).exists():
        try: return build_index(json.loads(CACHE.read_text(encoding='utf-8-sig')))
        except Exception as e:
            x=offline_index(); x['source']+=' • cache rejected'; return x
    return offline_index()
def install(raw):
    if len(raw)>MAX: raise ValueError('Bundle too large.')
    x=build_index(json.loads(raw)); security.atomic_write(CACHE,raw); return x
def refresh():
    return install(security.download(DATA_URL,MAX))
def resolve(index,tid):
    seen=set()
    while tid in index['revoked_by'] and tid not in seen: seen.add(tid); tid=index['revoked_by'][tid]
    return tid if tid in index['techniques'] else None
RULESET_VERSION='3.1.0'
CONTEXT_CUE=re.compile(r'\b(?:no evidence|not (?:observed|detected|identified|found|confirmed)|did not|was not|were not|false positive|authorized maintenance|planned maintenance|approved maintenance|simulation|exercise|test only|blocked attempt|hypothetical|could occur|may attempt|may perform|may use|should (?:prevent|detect|monitor|block)|mitigation guidance|historical report|previous incident|quoted threat intelligence|adversaries may)\b',re.I)
OBSERVED_CUE=re.compile(r'\b(?:detected|observed|identified|recorded|reported|unexpected|unauthori[sz]ed|modified|changed|occurred|alerted)\b',re.I)
def chunks_with_offsets(text):
    start=0
    for m in re.finditer(r'\n+|(?<=[.!?])\s+',text):
        if text[start:m.start()].strip(): yield text[start:m.start()],start
        start=m.end()
    if text[start:].strip(): yield text[start:],start

def context_tag(text,kind):
    if CONTEXT_CUE.search(text): return 'mentioned','Reporting/negation/authorized-context cue'
    if kind in ('Explicit ID','Name match'): return 'mentioned','Reference/name alone is not observed behavior'
    if kind=='Text similarity': return 'inferred','Text similarity is a weak signal'
    return ('observed','Text asserts observation; not independently verified') if OBSERVED_CUE.search(text) else ('inferred','Behavioral phrase without observation context')

def add_signal(hits,tid,weight,kind,s,offset,mstart,mend,rule_id=''):
    tag,reason=context_tag(s,kind)
    if CONTEXT_CUE.search(s): weight=min(weight,.5)
    h=hits.setdefault(tid,{'score':0,'evidence':[],'signals':[],'status':'Candidate','notes':'','score_breakdown':{},'evidence_spans':[],'confidence':'Low','evidence_type':'mentioned','rule_ids':[]})
    old=h['score_breakdown'].get(kind,0)
    if weight>old:
        h['score']+=weight-old;h['score_breakdown'][kind]=weight
    if kind not in h['signals']: h['signals'].append(kind)
    if rule_id and rule_id not in h['rule_ids']: h['rule_ids'].append(rule_id)
    if len(h['evidence_spans'])<20:
        a=max(0,mstart-70);b=min(len(s),mend+70)
        h['evidence_spans'].append({'start':offset+mstart,'end':offset+mend,'context_start':offset+a,'text':s[a:b],'kind':kind,'category':tag,'reason':reason,'weight':weight,'rule_id':rule_id})
        h['evidence'].append(kind+' ['+tag+']: '+s[a:b][:300]+' ('+reason+')')
    if weight>.5 and {'mentioned':0,'inferred':1,'observed':2}[tag]>{'mentioned':0,'inferred':1,'observed':2}[h['evidence_type']]: h['evidence_type']=tag

def finalize_hits(hits,min_score):
    for h in hits.values():
        # A name, ID and regex on the same phrase are correlated, not independent evidence.
        observed=[s for s in h['evidence_spans'] if s['category']=='observed' and s['weight']>.5]
        distinct=any(a['end']<=b['start'] and a['kind']!=b['kind'] for a in observed for b in observed)
        # No automatic High: independent sources and adversarial intent are not established by one report.
        h['confidence']='Medium' if distinct else 'Low'
        h['validation']='Unvalidated — analyst review required'
    return dict(sorted(((k,v) for k,v in hits.items() if v['score']>=min_score),key=lambda p:(-p[1]['score'],p[0])))

def map_text(text,index,min_score=3.0,fuzzy=False):
    security.bounded_text(text); hits={}; chunks=list(chunks_with_offsets(text)); names=[]
    for tid,t in index['techniques'].items():
        name=t['short']; needle=t['name'] if '.' in tid and name in ('Command Message','Reporting Message') else name
        if len(tokenize(needle))>=2 and 7<=len(needle)<=300: names.append((tid,re.compile(r'(?<!\w)'+re.escape(needle)+r'(?!\w)',re.I)))
    for chunk,offset in chunks:
        for m in re.finditer(r'\bT\d{4}(?:\.\d{3})?\b',chunk,re.I):
            tid=resolve(index,m.group().upper())
            if tid: add_signal(hits,tid,6,'Explicit ID',chunk,offset,m.start(),m.end())
        for i,(pattern,tid) in enumerate(RULES):
            m=re.search(pattern,chunk,re.I); tid=resolve(index,tid)
            if m and tid: add_signal(hits,tid,4,'OT rule',chunk,offset,m.start(),m.end(),f'builtin-{i+1:02d}')
        for tid,pattern in names:
            m=pattern.search(chunk)
            if m: add_signal(hits,tid,3,'Name match',chunk,offset,m.start(),m.end())
    if fuzzy:
        docs={tid:Counter(tokenize(t['name']+' '+t['desc'])) for tid,t in index['techniques'].items() if t['desc']}
        df=Counter(k for d in docs.values() for k in d); idf={k:math.log((len(docs)+1)/(v+1))+1 for k,v in df.items()}
        vectors={tid:{k:math.log1p(v)*idf[k] for k,v in d.items()} for tid,d in docs.items()}; norms={tid:math.sqrt(sum(v*v for v in d.values())) for tid,d in vectors.items()}
        for chunk,offset in chunks:
            q=Counter(tokenize(chunk)); qw={k:math.log1p(v)*idf[k] for k,v in q.items() if k in idf}; qn=math.sqrt(sum(v*v for v in qw.values()))
            if not qn: continue
            for tid,d in vectors.items():
                common=qw.keys() & d.keys()
                if len(common)<3 or not norms[tid]: continue
                sim=sum(qw[k]*d[k] for k in common)/(qn*norms[tid])
                if sim>=.30: add_signal(hits,tid,min(3,round(sim*5,2)),'Text similarity',chunk,offset,0,min(len(chunk),220))
    return finalize_hits(hits,min_score)

def literal_map(text,index,threshold=3,fuzzy=False,rules=()):
    # Retain subthreshold signals until custom rules have been combined.
    result=map_text(text,index,0,fuzzy)
    if not isinstance(rules,(list,tuple)) or len(rules)>200: raise ValueError('At most 200 custom literal rules.')
    for rule in rules:
        if rule.get('suppressed','').lower()=='yes': continue
        phrase=rule.get('phrase','').strip(); tid=resolve(index,rule.get('technique','').upper())
        if not tid or not 3<=len(phrase)<=200: continue
        pattern=re.compile(re.escape(phrase),re.I)
        required=[x.strip().casefold() for x in rule.get('required','').split(',') if x.strip()]
        optional=[x.strip().casefold() for x in rule.get('optional','').split(',') if x.strip()]
        exclusions=[x.strip().casefold() for x in rule.get('exclude','').split(',') if x.strip()]
        proximity=int(rule.get('proximity') or 100)
        if not 1<=proximity<=1000: raise ValueError('Custom-rule proximity must be 1–1000 characters.')
        proto=rule.get('protocol','').strip().casefold()
        ruleid='custom-'+__import__('hashlib').sha256(json.dumps(rule,sort_keys=True).encode()).hexdigest()[:12]
        for chunk,offset in chunks_with_offsets(text):
            m=pattern.search(chunk)
            if not m: continue
            local=chunk[max(0,m.start()-proximity):min(len(chunk),m.end()+proximity)].casefold()
            if any(t not in local for t in required) or any(t in local for t in exclusions) or (proto and proto not in local): continue
            # Modbus write operations require a logged write function code if a protocol-scoped rule is used.
            if 'modbus' in proto and 'write' in phrase.casefold() and not re.search(r'\b(?:fc|function(?: code)?)\s*[:=]?\s*(?:5|6|15|16)\b',local,re.I): continue
            add_signal(result,tid,4+min(1,sum(t in local for t in optional)*.25),'Custom literal rule',chunk,offset,m.start(),m.end(),ruleid)
    result=finalize_hits(result,threshold)
    fingerprint=provenance.digest(index); rules_hash=provenance.digest(rules)
    for h in result.values(): h.update(catalog_sha256=fingerprint,rule_set_version=RULESET_VERSION,custom_rules_sha256=rules_hash,catalog_version=index.get('version',''))
    return result

def isolated_map(text,index,threshold=3,fuzzy=False,rules=(),timeout=15):
    """A killable report-level deadline; custom input remains literal, never regex."""
    security.bounded_text(text)
    payload=json.dumps(dict(text=text,index=index,threshold=threshold,fuzzy=fuzzy,rules=rules),ensure_ascii=True)
    try:
        run=subprocess.run([sys.executable,str(ROOT/'mapping_worker.py')],input=payload,encoding='utf-8',stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
    except subprocess.TimeoutExpired as e: raise ValueError('Mapping exceeded the time budget. Split the report into smaller inputs.') from e
    if run.returncode!=0: raise ValueError('Mapping failed; check the input and custom rules.')
    return json.loads(run.stdout)

def navigator_layer(hits,index,name='ICS Threat Mapper review'):
    techs=[]
    for tid,h in hits.items():
        if tid not in index['techniques'] or h.get('status')=='Rejected': continue
        for tactic in index['techniques'][tid]['tactics'] or [None]:
            e={'techniqueID':tid,'score':round(h['score'],2),'enabled':True,'comment':('Review: '+h.get('status','Candidate')+'; '+('Unvalidated; ' if h.get('status')!='Confirmed' else '')+'; '+h.get('notes','')+'; '+'; '.join(h.get('evidence',[])))[:1000]}
            if tactic: e['tactic']=tactic
            if h.get('status')=='Confirmed': e['color']='#6bd6a3'
            elif h['score']==0: e['color']='#e8ab60'
            techs.append(e)
    versions={'layer':'4.5','navigator':'5.0.0'}
    if index['version']: versions['attack']=str(index['version']).split('.')[0]
    return {'name':name,'versions':versions,'domain':'ics-attack','description':'Heuristic evidence mapping; scores are match strength, not risk or confidence. '+index['source'],'sorting':0,'gradient':{'colors':['#ffe9b0','#db7d28'],'minValue':0,'maxValue':max(1,max((e['score'] for e in techs),default=1))},'techniques':techs}

def navigator_import(layer,index):
    if not isinstance(layer,dict) or layer.get('domain')!='ics-attack' or layer.get('versions',{}).get('layer')!='4.5': raise ValueError('Expected an ICS Navigator layer format 4.5.')
    rows=layer.get('techniques',[])
    if not isinstance(rows,list) or len(rows)>5000: raise ValueError('Invalid layer or too many entries.')
    out={}
    for r in rows:
        if not isinstance(r,dict): raise ValueError('Invalid layer entry.')
        tid=r.get('techniqueID',''); score=r.get('score',0)
        if not isinstance(tid,str) or not re.fullmatch(r'T\d{4}(?:\.\d{3})?',tid) or type(score) not in (int,float) or not math.isfinite(score) or not 0<=score<=100: raise ValueError('Invalid technique or score in layer.')
        if r.get('enabled') is False: continue
        h=out.setdefault(tid,{'score':0,'evidence':['Imported Navigator annotation; not evidence of observed behavior.'],'signals':[],'notes':'','status':'Candidate','confidence':'Low','evidence_type':'mentioned','validation':'Unvalidated — analyst review required'})
        h['score']=max(h['score'],score)
        if r.get('comment'): h['notes']=(h['notes']+' '+str(r['comment']))[:2000]
    return out

DEMO_PROJECTS={'steel-mill':'steel-mill.json','water-treatment':'water-treatment.json','electric-substation':'electric-substation.json'}
def demo_project(name):
    if not isinstance(name,str) or name not in DEMO_PROJECTS: raise ValueError('Unknown demo project.')
    folder=ROOT/'samples'/'demo-projects'
    path=folder/DEMO_PROJECTS[name]
    if any(p.is_symlink() for p in (ROOT/'samples',folder,path)) or not path.is_file(): raise ValueError('Demo project file unavailable or unsafe.')
    if path.stat().st_size>1_000_000: raise ValueError('Demo project file too large.')
    return json.loads(path.read_text(encoding='utf-8'))

def serve(port=0,open_browser=True):
    state={'index':load_index()}; token=secrets.token_urlsafe(24)
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(20)
            super().setup()
        def security_headers(self):
            for k,v in [('Content-Security-Policy',security.CSP),('Cross-Origin-Resource-Policy','same-origin'),('X-Frame-Options','DENY'),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('Referrer-Policy','no-referrer')]: self.send_header(k,v)
        def send(self,obj,status=200,html=False,plain=False,js=False):
            raw=obj.encode() if html or plain or js else json.dumps(obj,ensure_ascii=False).encode(); self.send_response(status); self.send_header('Content-Type','application/javascript; charset=utf-8' if js else 'text/html; charset=utf-8' if html else ('text/plain; charset=utf-8' if plain else 'application/json; charset=utf-8')); self.send_header('Content-Length',str(len(raw))); self.security_headers(); self.end_headers(); self.wfile.write(raw)
        def valid_host(self): return self.headers.get_all('Host')==[f'127.0.0.1:{self.server.server_port}']
        def valid_origin(self,required=False):
            origins=self.headers.get_all('Origin')
            return (not required and origins is None) or origins==[f'http://127.0.0.1:{self.server.server_port}']
        def do_GET(self):
            if not self.valid_host() or not self.valid_origin(): return self.send({'error':'Invalid host'},403)
            if self.path=='/': return self.send((ROOT/'index.html').read_text(encoding='utf-8'),html=True)
            if self.path=='/app.js': return self.send((ROOT/'app.js').read_text(encoding='utf-8').replace('__LOCAL_TOKEN__',token),js=True)
            if self.path=='/workspace.js': return self.send((ROOT/'workspace.js').read_text(encoding='utf-8'),js=True)
            if self.path=='/api/index': return self.send(state['index'])
            if self.path in ('/LICENSE','/LICENSE-MITRE.txt','/THIRD-PARTY-NOTICES.md'):
                return self.send((ROOT/self.path[1:]).read_text(encoding='utf-8'),plain=True)
            return self.send({'error':'Not found'},404)
        def do_POST(self):
            if not self.valid_host() or not self.valid_origin(required=True) or self.headers.get_all('X-Mapper-Token')!=[token]: return self.send({'error':'Invalid local token'},403)
            try:
                if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length',[]))!=1: return self.send({'error':'Invalid request framing'},400)
                n=int(self.headers['Content-Length'])
                if not 0<=n<=(intelligence.LIMIT if self.path.startswith('/api/feed-import/') else MAX): return self.send({'error':'Request too large.'},413)
                raw=self.rfile.read(n)
                if len(raw)!=n: return self.send({'error':'Incomplete request'},400)
                if self.path.startswith('/api/feed-import/'): return self.send(intelligence.ingest(self.path.rsplit('/',1)[1],raw))
                d=json.loads(raw) if self.path!='/api/import' else None
                if self.path=='/api/feed-status': return self.send(intelligence.status())
                if self.path=='/api/feed-refresh': return self.send(intelligence.refresh(d['kind']))
                if self.path=='/api/feed-search': return self.send(intelligence.search(d['kind'],d.get('q',''),d.get('type','')))
                if self.path=='/api/feed-detail': return self.send(intelligence.detail(d['kind'],d['id']))
                if self.path=='/api/feed-matrix': return self.send(intelligence.matrix(d['kind']))
                if self.path=='/api/enterprise-map': return self.send(intelligence.enterprise_map(d['text']))
                if self.path=='/api/feed-enrich': return self.send(intelligence.enrich(d['cves']))
                if self.path=='/api/project-compare': return self.send(advanced.compare(workspace.project_get(d['id'])['body'],d['body']))
                if self.path=='/api/backup-encrypt': return self.send(advanced.encrypt(d['project'],d['password']))
                if self.path=='/api/backup-decrypt': return self.send(advanced.decrypt(d['backup'],d['password']))
                if self.path=='/api/provenance': return self.send(provenance.build(state['index'],intelligence.status(),d.get('analyst',''),d.get('rules',[])))
                if self.path=='/api/project-xlsx':
                    d['provenance']=provenance.build(state['index'],intelligence.status(),d['body'].get('analyst',''),d['body'].get('rules',[])); payload=excel_report.project_xlsx(d,state['index']); self.send_response(200); self.send_header('Content-Type',excel_report.MIME); self.send_header('Content-Disposition','attachment; filename="ics-project-report.xlsx"'); self.send_header('Content-Length',str(len(payload))); self.security_headers(); self.end_headers(); self.wfile.write(payload); return
                if self.path=='/api/asset-import': return self.send(workspace.asset_import(d['text']))
                if self.path=='/api/demo-project': return self.send(demo_project(d.get('name')))
                if self.path=='/api/projects': return self.send(workspace.project_list())
                if self.path=='/api/project-save': return self.send(workspace.project_save(d))
                if self.path=='/api/project-load': return self.send(workspace.project_get(d['id']))
                if self.path=='/api/evidence': return self.send(workspace.evidence(d['text'],d['source']))
                if self.path=='/api/lint': return self.send(assessment.lint(d))
                if self.path=='/api/security-levels': return self.send(assessment.levels(d))
                if self.path=='/api/paths-review': return self.send(assessment.paths(d))
                if self.path=='/api/prioritize': return self.send(assessment.prioritize(d['inputs'],d.get('weights')))
                if self.path=='/api/snapshot-create': return self.send(workspace.snapshot_create(d['id'],d['revision'],d['label']))
                if self.path=='/api/snapshots': return self.send(workspace.snapshots(d['id']))
                if self.path=='/api/snapshot-compare': return self.send(advanced.compare(workspace.snapshot_get(d['id'],d['snapshot']),d['body']))
                if self.path=='/api/audit': return self.send(workspace.audit_list(d['id']))
                if self.path=='/api/assess': return self.send(workspace.assess(d))
                if self.path=='/api/parse': return self.send(workspace.parse_events(d['text'],d['format'],d.get('year'),d.get('timezone')))
                if self.path=='/api/config-review': return self.send(workspace.config_review(d['text'],d['vendor'])+assessment.acl_hygiene(d['text'],d['vendor']))
                if self.path=='/api/config-drift': return self.send(assessment.drift(d['baseline'],d['current']))
                if self.path=='/api/map':
                    text=d['text']; threshold=float(d.get('threshold',3));
                    if not isinstance(text,str) or len(text)>200_000 or not 0<=threshold<=20: raise ValueError('Invalid text or threshold; maximum 200,000 characters.')
                    return self.send(isolated_map(text,state['index'],threshold,bool(d.get('fuzzy')),d.get('rules',[])))
                if self.path=='/api/refresh': state['index']=refresh(); return self.send(state['index'])
                if self.path=='/api/import': state['index']=install(raw); return self.send(state['index'])
                if self.path=='/api/navigator-import': return self.send(navigator_import(d,state['index']))
                if self.path=='/api/layer': return self.send(navigator_layer(d['hits'],state['index'],d.get('name','ICS Threat Mapper review')))
                return self.send({'error':'Not found'},404)
            except (ValueError, TypeError, KeyError) as e:
                return self.send({'error':str(e)[:300] if type(e) is ValueError else 'Invalid request data.'},400)
            except (TimeoutError, OSError):
                return self.send({'error':'Local operation or download failed.'},400)
            except Exception:
                return self.send({'error':'Operation failed.'},500)
        def log_message(self,*args): pass
    http=ThreadingHTTPServer(('127.0.0.1',port),Handler); url=f'http://127.0.0.1:{http.server_port}/'; print('Local ICS Threat Mapper: '+url+' (Ctrl+C to stop)',flush=True)
    if open_browser: threading.Timer(.4,lambda:webbrowser.open(url)).start()
    try: http.serve_forever()
    except KeyboardInterrupt: pass
    finally: http.server_close()
def main():
    if sys.version_info < (3,11): raise SystemExit('Python 3.11 or newer required.')
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('input',nargs='?'); p.add_argument('--layer'); p.add_argument('--top',type=int,default=10); p.add_argument('--min-score',type=float,default=3); p.add_argument('--refresh',action='store_true'); p.add_argument('--fuzzy',action='store_true'); p.add_argument('--port',type=int,default=0); p.add_argument('--no-browser',action='store_true'); a=p.parse_args()
    if a.refresh: refresh()
    if not a.input: return serve(a.port,not a.no_browser)
    x=load_index(); text=sys.stdin.read(security.MAX_TEXT+1) if a.input=='-' else security.read_text_file(Path(a.input)); hits=map_text(text,x,a.min_score,a.fuzzy); print(x['source'],len(hits),'candidates')
    for tid,h in list(hits.items())[:a.top]: print(tid,x['techniques'][tid]['name'],h['score'],*h['evidence'],sep=' | ')
    if a.layer: security.atomic_write(Path(a.layer),json.dumps(navigator_layer(hits,x),indent=2).encode())
if __name__=='__main__': main()
