"""Offline index of public ATT&CK ICS identifiers, titles and matrix placements.
Source: https://attack.mitre.org/matrices/ics/ and /techniques/ics/ (2026-11-28).
© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
See LICENSE-MITRE.txt for the applicable license and disclaimers.
Full descriptions/relationships are supplied by an optional official STIX import.
"""
TACTICS = ['Initial Access','Execution','Persistence','Privilege Escalation','Evasion','Discovery','Lateral Movement','Collection','Command and Control','Inhibit Response Function','Impair Process Control','Impact']
ROWS = '''T0817|Drive-by Compromise|0
T0819|Exploit Public-Facing Application|0
T0866|Exploitation of Remote Services|0,6
T0822|External Remote Services|0
T0883|Internet Accessible Device|0
T0886|Remote Services|0,6
T0847|Replication Through Removable Media|0
T0848|Rogue Master|0
T0865|Spearphishing Attachment|0
T0862|Supply Chain Compromise|0
T0864|Transient Cyber Asset|0
T0860|Wireless Compromise|0
T0895|Autorun Image|1
T0858|Change Operating Mode|1,4
T1701|Command and Scripting Interpreter|1
T0871|Execution through API|1
T0823|Graphical User Interface|1
T0874|Hooking|1,3
T0821|Modify Controller Tasking|1
T0834|Native API|1
T0863|User Execution|1
T1694|Insecure Credentials|2,6
T1693|Modify Firmware|2,9,10
T0889|Modify Program|2
T0873|Project File Infection|2
T0859|Valid Accounts|2,6
T0890|Exploitation for Privilege Escalation|3
T0820|Exploitation for Evasion|4
T0872|Indicator Removal on Host|4
T0849|Masquerading|4
T0851|Rootkit|4,9
T0894|System Binary Proxy Execution|4
T1692|Unauthorized Message|4,10
T0840|Network Connection Enumeration|5
T0842|Network Sniffing|5
T0846|Remote System Discovery|5
T0888|Remote System Information Discovery|5
T0887|Wireless Sniffing|5,7
T0867|Lateral Tool Transfer|6
T0843|Program Download|6
T0830|Adversary-in-the-Middle|7
T0802|Automated Collection|7
T0811|Data from Information Repositories|7
T0893|Data from Local System|7
T0868|Detect Operating Mode|7
T0877|I/O Image|7
T0801|Monitor Process State|7
T0861|Point & Tag Identification|7
T0845|Program Upload|7
T0852|Screen Capture|7
T0885|Commonly Used Port|8
T0884|Connection Proxy|8
T0869|Standard Application Layer Protocol|8
T0800|Activate Firmware Update Mode|9
T0878|Alarm Suppression|9
T1695|Block Communications|9
T1691|Block Operational Technology Message|9
T0892|Change Credential|9
T0809|Data Destruction|9
T0814|Denial of Service|9
T0816|Device Restart/Shutdown|9
T0835|Manipulate I/O Image|9
T0838|Modify Alarm Settings|9
T0881|Service Stop|9
T0806|Brute Force I/O|10
T0836|Modify Parameter|10
T0879|Damage to Property|11
T0813|Denial of Control|11
T0815|Denial of View|11
T0826|Loss of Availability|11
T0827|Loss of Control|11
T0828|Loss of Productivity and Revenue|11
T0837|Loss of Protection|11
T0880|Loss of Safety|11
T0829|Loss of View|11
T0831|Manipulation of Control|11
T0832|Manipulation of View|11
T0882|Theft of Operational Information|11'''
CHILDREN = {'T1701':['PowerShell','Windows Command Shell','Unix Shell','Visual Basic','Python','JavaScript'], 'T1694':['Default Credentials','Hardcoded Credentials'], 'T1693':['System Firmware','Module Firmware'], 'T0873':['Siemens Project File Format'], 'T1692':['Command Message','Reporting Message'], 'T0846':['Port Scan','Broadcast Discovery','Multicast Discovery'], 'T0843':['Download All','Online Edit','Program Append'], 'T0869':['DNS','Publish/Subscribe Protocols'], 'T1695':['Serial COM','Ethernet','Wi-Fi'], 'T1691':['Command Message','Reporting Message']}
def slug(n): return n.lower().replace(' ','-')
def offline_index():
    names={slug(n):n for n in TACTICS}; tech={}
    for row in ROWS.splitlines():
        tid,name,phases=row.split('|'); tactics=[slug(TACTICS[int(i)]) for i in phases.split(',')]
        tech[tid]={'id':tid,'name':name,'short':name,'desc':'','tactics':tactics,'platforms':[],'mitigations':[],'detections':[]}
        for i,child in enumerate(CHILDREN.get(tid,[]),1):
            cid=f'{tid}.{i:03d}'; tech[cid]={**tech[tid],'id':cid,'name':name+': '+child,'short':child}
    return {'techniques':tech,'tactic_names':names,'revoked_by':{'T0855':'T1692.001'},'legacy_suggestions':{'T0807':'Deprecated in v20; review T1701 or an appropriate sub-technique (not an automatic equivalence).','T0853':'Deprecated in v20; review T1701 or an appropriate sub-technique (not an automatic equivalence).'},'version':'20','source':'Offline ATT&CK v20-series matrix snapshot • 2026-11-28 (titles and tactics only; exact patch not pinned)'}
