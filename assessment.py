"""Passive project-quality and documented-connectivity assessments.
No active discovery, route simulation, device access, or compliance certification.
"""
from collections import defaultdict, deque
import ipaddress, math, re

def item(title,detail,ref,priority='Review'):
    return {'title':title,'detail':detail,'reference':ref,'priority':priority}

def lint(body):
    out=[]; names=defaultdict(list); ips=defaultdict(list); identity=defaultdict(list)
    policies=body.get('policies',[]); zones=set(); policy_zones={p.get(k) for p in policies for k in ('source','destination')}
    for a in body.get('assets',[]):
        name=a.get('name',''); names[name].append(a); z=a.get('zone',''); site=a.get('site','').strip().casefold(); vrf=a.get('vrf','').strip().casefold() or '(unspecified/default)'
        if z: zones.add(z)
        if not z or a.get('level') not in {'0','1','2','3','3.5','4','5'}: out.append(item('Missing zone or Purdue level','Document intended placement.',name))
        for field,parser in [('ip',ipaddress.ip_address),('gateway',ipaddress.ip_address),('subnet',lambda x:ipaddress.ip_network(x,strict=False))]:
            if not a.get(field): continue
            try: value=str(parser(a[field]))
            except ValueError: out.append(item('Invalid '+field,'Review address format.',name)); continue
            if field=='ip':
                ips[(site,vrf,value)].append(name); identity[(site,(a.get('cell') or z).casefold(),vrf,value)].append(name)
        if a.get('mac') and not re.fullmatch(r'(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|[0-9a-fA-F]{12}|(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}',a['mac']): out.append(item('Invalid MAC format','Review the recorded hardware address.',name))
    for name,records in names.items():
        if not name or len(records)>1: out.append(item('Missing or duplicate asset label','Flow references by label are ambiguous; assign a distinct display name.',name or '(blank)'))
    for (site,vrf,ip),labels in ips.items():
        if len(labels)>1: out.append(item('Duplicate IP within site / VRF','May be intentional; validate shared IPs and routing domains. '+', '.join(labels),f'{site or "unspecified site"} / {vrf} / {ip}','High'))
    for key,labels in identity.items():
        if len(labels)>1: out.append(item('Duplicate asset identity','Records retained; no automatic merge. '+', '.join(labels),' / '.join(key)))
    for z in sorted(zones-policy_zones): out.append(item('Zone without policy','Record approved conduits or intentional isolation.',z))
    for f in body.get('flows',[]):
        for k in ('source','destination'):
            if len(names[f.get(k,'')])!=1: out.append(item('Unknown or ambiguous flow endpoint',k+' must identify exactly one asset.',f.get(k,'') or '(blank)'))
    for f in body.get('findings',[]):
        if not f.get('owner','').strip(): out.append(item('Finding without owner','Assign accountable reviewer or remediation owner.',f.get('title','Untitled')))
    return out

def levels(body):
    out=[]
    for kind in ('zones','policies'):
        for r in body.get(kind,[]):
            ref=r.get('name','') if kind=='zones' else f"{r.get('source','')} → {r.get('destination','')} / {r.get('protocol','')}"
            t,a=r.get('slt',''),r.get('sla',''); ev=r.get('sl_evidence','')
            if t not in ('0','1','2','3','4') or a not in ('0','1','2','3','4'): status='Not assessed'; gap=''
            elif not ev.strip(): status='Unvalidated'; gap=str(max(0,int(t)-int(a)))
            else: gap=str(max(0,int(t)-int(a))); status='Gap' if int(a)<int(t) else 'Recorded target met'
            out.append({'type':'Zone' if kind=='zones' else 'Conduit','reference':ref,'target':t,'achieved':a,'gap':gap,'status':status,'evidence':ev})
    return out

def paths(body):
    # Use only uniquely named endpoints; ambiguous endpoints never establish a path.
    if len(body.get('assets',[]))>1500 or len(body.get('flows',[]))>5000: raise ValueError('Path review supports up to 1,500 assets and 5,000 flows; narrow the project scope.')
    rows=defaultdict(list)
    for a in body.get('assets',[]): rows[a.get('name','')].append(a)
    assets={k:v[0] for k,v in rows.items() if k and len(v)==1}; adj=defaultdict(set)
    for f in body.get('flows',[]):
        a,b=f.get('source'),f.get('destination')
        if f.get('status')=='Observed allowed' and a in assets and b in assets: adj[a].add(b)
    def reach(src,skip_dmz=False):
        pred={src:None}; q=deque([src])
        while q:
            a=q.popleft()
            for b in sorted(adj[a]):
                if b in pred or (skip_dmz and assets[b].get('level')=='3.5'): continue
                pred[b]=a; q.append(b)
        return pred
    def trace(pred,target):
        r=[]; cur=target
        while cur is not None: r.append(cur); cur=pred[cur]
        return ' → '.join(reversed(r))
    out=[]; max_results=500
    for src,a in assets.items():
        level=a.get('level'); corporate=level in ('4','5'); control=level in ('0','1','2')
        if not (corporate or control): continue
        pred=reach(src,skip_dmz=corporate)
        for dst in pred:
            if src==dst: continue
            b=assets[dst]; target=b.get('level'); route=trace(pred,dst)
            if corporate and target in ('0','1','2','3'): out.append(item('Recorded Level 3.5 bypass path','Observed-allowed edges form a graph path avoiding recorded DMZ assets; not proof of routable reachability.',route,'High'))
            if control and target in ('4','5'): out.append(item('Recorded control-to-enterprise path','Review cross-boundary egress; no actual routing or ACL simulation.',route,'High'))
            if len(out)>=max_results: return out+[item('Path result limit','First 500 paths shown; narrow scope.','Project')]
    # Critical assets or explicit crown-jewel markers; bounded by result count.
    for src,a in assets.items():
        if a.get('level') not in ('4','5'): continue
        pred=reach(src)
        for dst in pred:
            if src!=dst and (assets[dst].get('crown_jewel','').lower()=='yes' or assets[dst].get('criticality')=='Critical'):
                out.append(item('Recorded path to crown-jewel asset','Graph of recorded observed-allowed edges; analyst must validate transit and policy.',trace(pred,dst),'High'))
                if len(out)>=max_results: return out+[item('Path result limit','First 500 paths shown; narrow scope.','Project')]
    # Multi-zone records are indicators, never proof of a dual-homed physical host.
    host=defaultdict(list)
    for a in body.get('assets',[]):
        key=(a.get('site','').casefold(),a.get('hostname','').casefold() or a.get('serial','').casefold())
        if key[1]: host[key].append(a)
    for key,rs in host.items():
        if len({r.get('zone') for r in rs if r.get('zone')})>1: out.append(item('Possible dual-homed host','Shared hostname or serial across zones; verify device identity and interfaces.',', '.join(r.get('name','') for r in rs),'High'))
    return out

DEFAULT_WEIGHTS={'criticality':25,'safety':30,'exposure':25,'kev':10,'epss':10}
def prioritize(inputs,weights=None):
    weights=DEFAULT_WEIGHTS if weights is None else weights
    if set(weights)!=set(DEFAULT_WEIGHTS) or any(type(v) not in (int,float) or not math.isfinite(v) or v<0 for v in weights.values()) or sum(weights.values())<=0: raise ValueError('Weights must be finite, nonnegative and have a positive sum.')
    scores={}
    for k in ('criticality','safety','exposure'):
        v=inputs.get(k)
        if type(v) not in (int,float) or not 1<=v<=5: raise ValueError('Criticality, safety and exposure must be 1–5.')
        scores[k]=(v-1)/4
    kev=inputs.get('kev','Unknown')
    if kev not in ('Listed','Not listed','Unknown'): raise ValueError('Invalid KEV status.')
    scores['kev']=None if kev=='Unknown' else 1 if kev=='Listed' else 0
    epss=inputs.get('epss'); scores['epss']=epss
    if epss is not None and (type(epss) not in (float,int) or not 0<=epss<=1): raise ValueError('EPSS must be a probability from 0 to 1 or unknown.')
    denominator=sum(w for k,w in weights.items() if scores[k] is not None)
    if denominator<=0: raise ValueError('At least one known input must have positive weight.')
    score=round(100*sum(w*scores[k] for k,w in weights.items() if scores[k] is not None)/denominator,1)
    return {'score':score,'inputs':inputs,'weights':weights,'normalized':scores,'unknown':[k for k,v in scores.items() if v is None],'safety_override':inputs['safety']==5,'method':'Weighted normalized known inputs; unknown inputs omitted and weights renormalized. Not a compliance or safety risk calculation.'}


def acl_hygiene(text,vendor):
    """Conservative ordered textual checks; no object expansion or route semantics."""
    import shlex, security
    security.bounded_text(text); out=[]; groups=defaultdict(list)
    if vendor in ('Cisco IOS / IOS-XE','Arista EOS'):
        group=None
        for i,line in enumerate(text.splitlines(),1):
            m=re.match(r'^\s*ip access-list (?:extended |standard )?(\S+)\s*$',line,re.I)
            if m: group=m.group(1);continue
            if line and not line[0].isspace(): group=None
            m=re.match(r'^\s*access-list\s+(\S+)\s+(permit|deny)\s+(.+)$',line,re.I)
            if m: groups[m[1]].append((i,m[2].lower(),m[3].lower().strip()));continue
            m=re.match(r'^\s+(?:\d+\s+)?(permit|deny)\s+(.+)$',line,re.I)
            if m and group: groups[group].append((i,m[1].lower(),m[2].lower().strip()))
        for name,rs in groups.items():
            seen={}; terminal=None
            for i,action,spec in rs:
                # Do not collapse time ranges/log qualifiers into equivalent rules.
                ref=f'ACL {name}, line {i}'
                if spec in ('ip any any','any') and action=='permit': out.append(item('Broad ACL permit','Review business justification and boundary policy.',ref,'High'))
                if (action,spec) in seen: out.append(item('Exact duplicate ACL rule',f'Equivalent text already appears at line {seen[(action,spec)]}; verify order and hit counts.',ref))
                if terminal is not None: out.append(item('Potentially shadowed ACL rule',f'An earlier unconditional any rule at line {terminal} appears to cover this rule; review actual ACL order and type.',ref))
                seen[(action,spec)]=i
                if spec=='ip any any' and terminal is None: terminal=i
    elif vendor=='Palo Alto set':
        rules={}
        for i,line in enumerate(text.splitlines(),1):
            try: parts=shlex.split(line)
            except ValueError: continue
            if not parts or parts[0]!='set' or 'security' not in parts or 'rules' not in parts: continue
            j=parts.index('rules');
            if len(parts)<j+4: continue
            key=tuple(parts[:j+2]); prop=parts[j+2]; value=' '.join(parts[j+3:]).strip('[] ').lower(); rules.setdefault(key,{'line':str(i)})[prop]=value
        for key,r in rules.items():
            if r.get('disabled')=='yes': continue
            ref='Palo Alto security rule '+key[-1]
            if r.get('action')=='allow' and all(r.get(k)=='any' for k in ('from','to','source','destination','application','service')): out.append(item('Broad Palo Alto allow rule','All six explicitly exported dimensions are any; review scope and logging.',ref,'High'))
            if r.get('action')=='allow' and r.get('log-end')=='no':out.append(item('Rule end logging disabled','Review compensating telemetry.',ref))
    return out


def drift(before,after):
    import difflib,security,hashlib
    security.bounded_text(before);security.bounded_text(after)
    # A diff may contain confidential configuration: user must sanitize before paste/export.
    if len(before.splitlines())>3000 or len(after.splitlines())>3000: raise ValueError('Diff supports up to 3,000 lines per configuration.')
    return {'baseline_sha256':hashlib.sha256(before.encode()).hexdigest(),'current_sha256':hashlib.sha256(after.encode()).hexdigest(),'diff':'\n'.join(difflib.unified_diff(before.splitlines(),after.splitlines(),fromfile='Approved baseline',tofile='Current',lineterm=''))[:200000]}
