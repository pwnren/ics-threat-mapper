"""Project comparison and optional authenticated encryption for backup files."""
import base64, hashlib, json, os
from collections import Counter
import workspace

def compare(old,new):
    out=[]
    for k in sorted(workspace.KINDS):
        a=Counter(json.dumps(r,sort_keys=True,ensure_ascii=False) for r in old.get(k,[])); b=Counter(json.dumps(r,sort_keys=True,ensure_ascii=False) for r in new.get(k,[]))
        out.append({'section':k,'before':sum(a.values()),'after':sum(b.values()),'added':sum((b-a).values()),'removed':sum((a-b).values())})
    for state in ('Candidate','Confirmed','Rejected'):
        a={id for id,h in old.get('hits',{}).items() if h.get('status')==state}; b={id for id,h in new.get('hits',{}).items() if h.get('status')==state}
        out.append({'section':state+' ICS mappings','before':len(a),'after':len(b),'added':len(b-a),'removed':len(a-b)})
    return out

def crypto():
    try: from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError: raise ValueError('Optional encrypted backups require cryptography: python -m pip install cryptography')
    return AESGCM

def key(password,salt):
    if not isinstance(password,str) or not 12<=len(password)<=1024: raise ValueError('Passphrase must be 12–1024 characters.')
    return hashlib.scrypt(password.encode(),salt=salt,n=2**15,r=8,p=1,dklen=32,maxmem=64*1024*1024)
def encrypt(d,password):
    salt=os.urandom(16); nonce=os.urandom(12); raw=json.dumps(d,ensure_ascii=False).encode(); aad=b'ICS-Threat-Mapper-backup-v1'
    ct=crypto()(key(password,salt)).encrypt(nonce,raw,aad)
    return {'format':'ics-encrypted-backup-1','salt':base64.b64encode(salt).decode(),'nonce':base64.b64encode(nonce).decode(),'ciphertext':base64.b64encode(ct).decode()}
def decrypt(d,password):
    try:
        if d.get('format')!='ics-encrypted-backup-1': raise ValueError('Invalid backup.')
        salt,nonce,ct=[base64.b64decode(d[k],validate=True) for k in ('salt','nonce','ciphertext')]
        if len(salt)!=16 or len(nonce)!=12 or len(ct)>10_000_000: raise ValueError('Invalid backup.')
        return json.loads(crypto()(key(password,salt)).decrypt(nonce,ct,b'ICS-Threat-Mapper-backup-v1'))
    except Exception as e: raise ValueError('Backup decryption failed: wrong passphrase, damaged file, or missing crypto dependency.') from e
