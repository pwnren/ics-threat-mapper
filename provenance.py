"""Export-time metadata, separate from historical evidence provenance."""
import hashlib,json
VERSION='3.1'
RULESET='3.1.0'
SCOPE='Passive analysis of supplied evidence and declared records only. No live network validation, compliance certification or guarantee of detection.'

def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=True,separators=(',',':')).encode()).hexdigest()

def build(index,feeds,analyst='',rules=()):
    return {'tool_version':VERSION,'rule_set_version':RULESET,'scope':SCOPE,'analyst':str(analyst)[:120] or 'Not specified','catalog_version':index.get('version','') or 'Unknown','catalog_source':index.get('source',''),'catalog_sha256':digest(index),'catalog_hash_scope':'Canonical in-memory index, not the upstream raw STIX file','custom_rules_sha256':digest(rules),'datasets':{k:{'version':v.get('version',''),'sha256':v.get('sha256',''),'source':v.get('source',''),'imported':v.get('imported',''),'attribution':v.get('attribution','')} for k,v in feeds.items()}}
