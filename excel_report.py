"""Dependency-free native XLSX writer for local project reports. All user text is literal."""
import io, math, re, zipfile
from xml.sax.saxutils import escape
from datetime import datetime, timezone
from pathlib import Path

NS = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'
REL = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
PKG = 'http://schemas.openxmlformats.org/package/2006/relationships'
CT = 'http://schemas.openxmlformats.org/package/2006/content-types'
DECL = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
MIME = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
LEVELS = [('5','Enterprise / external (Business services, email, internet, cloud)'),('4','Business network (ERP, business applications, email, Active Directory)'),('3.5','Industrial DMZ (Firewalls, jump servers, proxies, data transfer)'),('3','Enterprise (Site operations, MES, historians, OT servers, FactoryTalk services)'),('2','Supervisory control (SCADA, HMI, FactoryTalk View, engineering workstations)'),('1','Basic control (PLCs, controllers, controller LAN, remote I/O, RTUs, drives)'),('0','Physical process (Sensors, actuators, field I/O, motors, drives, valves)'),('Unknown','Unclassified')]
# Stable, human-readable reporting schema; raw captured text is deliberately omitted.
FIELDS = {
    'Assets': ('assets','name:Asset name|type:Asset type|level:Purdue level|zone:Security zone|ip:IP address|subnet:Subnet/CIDR|vlan:VLAN|vrf:VRF|vendor:Vendor/model|protocol:Protocols|criticality:Criticality|notes:Notes|hostname:Hostname|mac:MAC|serial:Serial|model:Model|firmware:Firmware/OS|gateway:Gateway|switchport:Switch port|location:Location|owner:Owner|lifecycle:Lifecycle|backup:Backup|safety:Safety impact|site:Site|cell:Cell|crown_jewel:Crown jewel'),
    'Flows': ('flows','source:Source asset|destination:Destination asset|protocol:Protocol|status:Observation|evidence:Evidence reference'),
    'Zone policies': ('policies','source:Source zone|destination:Destination zone|protocol:Protocol|decision:Decision|notes:Rationale|slt:SL-T|sla:SL-A|sl_evidence:Security level evidence'),
    'Detection coverage': ('coverage','technique:Technique ID|level:Purdue level|status:Coverage state|telemetry:Telemetry|test:Test evidence/date|notes:Notes|strategy:Detection strategy|analytic:Analytic|implementation:Implementation stage'),
    'Findings': ('findings','title:Finding|detail:Details|reference:Evidence reference|priority:Priority|owner:Owner'),
    'Remediation': ('tasks','title:Task|finding:Related finding|owner:Owner|due:Due date|status:Status|notes:Notes'),
    'Custom rules': ('rules','phrase:Literal phrase|technique:Technique ID|notes:Rationale|required:Required terms|optional:Optional terms|exclude:Excluded terms|protocol:Protocol context|proximity:Proximity|suppressed:Suppressed'),
    'Incident timeline': ('events','timestamp:Source timestamp|utc:Normalized UTC|source:Source|destination:Destination|protocol:Protocol|action:Action|message:Event message|format:Source format'),
    'Defensive controls': ('controls','title:Control / question|framework:Framework|reference:Reference|asset:Asset / zone|status:Status|evidence:Evidence / rationale'),
    'Vulnerabilities': ('vulnerabilities','cve:CVE identifier|asset:Candidate asset (verify applicability)|severity:Severity|kev:CISA KEV status|status:Disposition|notes:Source / verification date|epss:EPSS|percentile:Percentile|intel_date:Feed versions|intel_summary:Intelligence summary'),
    'Knowledge references': ('intel_links','domain:Dataset|reference:Source identifier|name:Record name|status:Disposition|source:Source URL|notes:Notes'),
    'Asset technique links': ('asset_techniques','asset:Asset|domain:Domain|technique:Technique|status:Disposition|evidence:Evidence'),
    'Security zones': ('zones','name:Zone name|site:Site|slt:SL-T|sla:SL-A|sl_evidence:Evidence|notes:Notes'),
    'Evidence register': ('evidence','source:Source / filename|timestamp:Capture timestamp|sha256:SHA-256 (UTF-8 text)')}

def clean(v):
    s=str(v if v is not None else '')
    s=re.sub(r'[^\x09\x0A\x0D\x20-\uD7FF\uE000-\uFFFD\U00010000-\U0010FFFF]', '\uFFFD', s)
    # Protect literal Excel escape sequences and enforce Excel's UTF-16 cell length.
    s=re.sub(r'_(?=x[0-9a-fA-F]{4}_)','_x005F_',s)
    raw=s.encode('utf-16-le')
    if len(raw)>65534: s=raw[:65480].decode('utf-16-le','ignore')+' [truncated; see JSON]'
    return escape(s)

def col(n):
    s=''
    while n: n,r=divmod(n-1,26); s=chr(65+r)+s
    return s

def sheet(rows):
    width=len(rows[0]); out=[f'<worksheet xmlns="{NS}"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><sheetFormatPr defaultRowHeight="18"/><cols>']
    for j in range(width):
        w=min(60,max(16,max((min(len(str(row[j])),58) for row in rows if j<len(row)),default=16)+2))
        out.append(f'<col min="{j+1}" max="{j+1}" width="{w}" customWidth="1"/>')
    out.append('</cols><sheetData>')
    for i,row in enumerate(rows,1):
        out.append(f'<row r="{i}">')
        for j,v in enumerate(row,1):
            ref=f'{col(j)}{i}'; style=1 if i==1 else 2
            if type(v) in (int,float) and math.isfinite(v): out.append(f'<c r="{ref}" s="{style}"><v>{v}</v></c>')
            else: out.append(f'<c r="{ref}" s="{style}" t="inlineStr"><is><t xml:space="preserve">{clean(v)}</t></is></c>')
        out.append('</row>')
    out.append(f'</sheetData><autoFilter ref="A1:{col(width)}{len(rows)}"/></worksheet>')
    return ''.join(out)

STYLES=f'''<styleSheet xmlns="{NS}"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><color rgb="FFFFFFFF"/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF17354A"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'''

def project_xlsx(data,index):
    body=data['body']; hits=body.get('hits',{}); assets=body.get('assets',[])
    if not isinstance(body,dict) or not isinstance(hits,dict): raise ValueError('Invalid project data.')
    for key,_ in FIELDS.values():
        rows=body.get(key,[])
        if not isinstance(rows,list) or len(rows)>5000 or any(not isinstance(r,dict) for r in rows): raise ValueError('Invalid or oversized project records: '+key)
    summary=[['Metric / detail','Value'],['Project',data.get('name') or 'ICS assessment'],['Exported UTC',datetime.now(timezone.utc).isoformat(timespec='seconds')],['Catalog',index.get('source','')],['ATT&CK version',index.get('version','')],['Assets',len(assets)],['Candidate mappings',sum(h.get('status')=='Candidate' for h in hits.values())],['Confirmed mappings',sum(h.get('status')=='Confirmed' for h in hits.values())],['Rejected mappings',sum(h.get('status')=='Rejected' for h in hits.values())],['Findings',len(body.get('findings',[]))],['Open remediation',sum(r.get('status')!='Complete' for r in body.get('tasks',[]))],['Note','Analyst review required. No compliance or detection guarantee. Raw captured evidence omitted. Notes, log messages and mapping excerpts may be sensitive. Long cells may be truncated; full project JSON retains original text.']]
    p=data.get('provenance',{})
    if p:
        for key in ('tool_version','rule_set_version','scope','analyst','catalog_version','catalog_source','catalog_sha256','catalog_hash_scope','custom_rules_sha256'):
            summary.append([key.replace('_',' ').title(),p.get(key,'')])
        for kind,meta in sorted(p.get('datasets',{}).items()):
            for key in ('version','sha256','source','imported','attribution'): summary.append([kind.upper()+' '+key,meta.get(key,'')])
        summary.append(['Provenance note','Export-time available datasets; may differ from the sources used when older mappings were created.'])
    mapping=[['Technique ID','Technique','Tactics','Match score','Review status','Evidence excerpts','Notes','Evidence type','Confidence','Validation','Score breakdown']]
    for tid,h in hits.items():
        t=index.get('techniques',{}).get(tid,{})
        mapping.append([tid,t.get('name',''),'; '.join(index.get('tactic_names',{}).get(p,p) for p in t.get('tactics',[])),h.get('score',''),h.get('status',''),'; '.join(h.get('evidence',[])),h.get('notes',''),h.get('evidence_type',''),h.get('confidence',''),'Analyst confirmed' if h.get('status')=='Confirmed' else 'Unvalidated',str(h.get('score_breakdown',{}))])
    purdue=[['Level','Illustrative label / examples','Asset count']]+[[level,label,sum(a.get('level')==level for a in assets)] for level,label in LEVELS]
    tabs={'Summary':summary,'Technique mappings':mapping,'Purdue levels':purdue}
    for title,(key,spec) in FIELDS.items():
        cols=[f.split(':',1) for f in spec.split('|')]; tabs[title]=[[v for k,v in cols]]+[[r.get(k,'') for k,v in cols] for r in body.get(key,[])]
    tabs['MITRE license']=[['MITRE attribution and license'],*[[line] for line in Path(__file__).with_name('LICENSE-MITRE.txt').read_text(encoding='utf-8').splitlines()]]
    count=len(tabs); buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
        def put(name,text): z.writestr(name,DECL+text)
        put('[Content_Types].xml',f'<Types xmlns="{CT}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'+''.join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' for i in range(1,count+1))+'</Types>')
        put('_rels/.rels',f'<Relationships xmlns="{PKG}"><Relationship Id="rId1" Type="{REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        put('xl/workbook.xml',f'<workbook xmlns="{NS}" xmlns:r="{REL}"><bookViews><workbookView/></bookViews><sheets>'+''.join(f'<sheet name="{escape(name)}" sheetId="{i}" r:id="rId{i}"/>' for i,name in enumerate(tabs,1))+'</sheets></workbook>')
        put('xl/_rels/workbook.xml.rels',f'<Relationships xmlns="{PKG}">'+''.join(f'<Relationship Id="rId{i}" Type="{REL}/worksheet" Target="worksheets/sheet{i}.xml"/>' for i in range(1,count+1))+f'<Relationship Id="rId{count+1}" Type="{REL}/styles" Target="styles.xml"/></Relationships>')
        put('xl/styles.xml',STYLES)
        for i,rows in enumerate(tabs.values(),1): put(f'xl/worksheets/sheet{i}.xml',sheet(rows))
    return buf.getvalue()
