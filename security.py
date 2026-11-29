"""Shared local security primitives. No third-party runtime dependencies."""
import os, ssl, sqlite3, tempfile, threading, time, urllib.request
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

MAX_TEXT=200_000
MAX_LINE=32_768
DOWNLOAD_HOSTS=frozenset({'raw.githubusercontent.com','www.cisa.gov','epss.empiricalsecurity.com'})
CSP="default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; font-src 'self'"

def bounded_text(text,limit=MAX_TEXT):
    if not isinstance(text,str) or len(text)>limit: raise ValueError(f'Text limit: {limit:,} characters.')
    if any(len(line)>MAX_LINE for line in text.splitlines()): raise ValueError(f'Line limit: {MAX_LINE:,} characters.')
    return text

def decode_text(raw):
    if raw.startswith((b'\xff\xfe',b'\xfe\xff')): return raw.decode('utf-16')
    try: return raw.decode('utf-8-sig')
    except UnicodeDecodeError: return raw.decode('cp1252',errors='replace')

def checked_url(url):
    p=urlsplit(url)
    if p.scheme!='https' or p.hostname not in DOWNLOAD_HOSTS or p.username is not None or p.password is not None or p.port not in (None,443):
        raise ValueError('Download URL or redirect is not an approved HTTPS source.')
    return url

class Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        return super().redirect_request(req,fp,code,msg,headers,checked_url(newurl))

def download(url,limit,timeout=45):
    checked_url(url)
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),Redirects(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    deadline=time.monotonic()+timeout
    with opener.open(urllib.request.Request(url,headers={'User-Agent':'ICS-Threat-Mapper/3.1'}),timeout=min(15,timeout)) as r:
        checked_url(r.geturl()); declared=r.headers.get('Content-Length')
        if declared is not None and int(declared)>limit: raise ValueError('Download exceeds size limit.')
        result=bytearray()
        while True:
            if time.monotonic()>deadline: raise ValueError('Download time limit exceeded.')
            chunk=r.read1(min(65536,limit-len(result)+1))
            if not chunk: break
            result.extend(chunk)
            if len(result)>limit: raise ValueError('Download exceeds size limit.')
        return bytes(result)

def private_path(path):
    """Fixed application paths only. Refuse symlinks, including SQLite sidecars."""
    p=Path(path)
    if '..' in p.parts or p.is_symlink(): raise ValueError('Unsafe local storage path.')
    for q in (p,p.with_name(p.name+'-wal'),p.with_name(p.name+'-shm'),p.with_name(p.name+'-journal')):
        if q.is_symlink(): raise ValueError('Unsafe local storage path.')
        if q.exists():
            if not q.is_file(): raise ValueError('Expected a regular storage file.')
            if os.name!='nt': os.chmod(q,0o600)
    return p

def atomic_write(path,raw):
    path=private_path(path)
    fd,tmp=tempfile.mkstemp(prefix='.mapper-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f: f.write(raw); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

_lock=threading.RLock()
_initialized=set()

def connect(path,schema,factory):
    with _lock:
        path=private_path(path); existed=path.exists() and path.stat().st_size>0
        # Exclusive creation gives private mode before SQLite opens it.
        if not path.exists():
            try: fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600); os.close(fd)
            except FileExistsError: pass
        c=sqlite3.connect(path,timeout=10,factory=factory)
        try:
            c.execute('PRAGMA foreign_keys=ON'); c.execute('PRAGMA busy_timeout=10000')
            version=c.execute('PRAGMA user_version').fetchone()[0]
            if version>1: raise ValueError('Database schema is newer than this application.')
            identity=(str(path.resolve()),path.stat().st_ino)
            if identity not in _initialized:
                if c.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]: raise ValueError('Database integrity check failed; restore from backup.')
            if version==0:
                if existed:
                    backup=private_path(path.with_name(path.name+'.pre-v1.bak'))
                    if not backup.exists():
                        fd=os.open(backup,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600); os.close(fd)
                        try:
                            with closing(sqlite3.connect(backup)) as dest: c.backup(dest)
                        except BaseException:
                            backup.unlink(missing_ok=True); raise
                c.executescript('BEGIN IMMEDIATE; '+schema+'; PRAGMA user_version=1; COMMIT;')
            c.execute('PRAGMA journal_mode=WAL'); private_path(path); _initialized.add(identity)
            return c
        except BaseException:
            c.close(); raise


def read_text_file(path,limit=800_000):
    # The CLI is explicitly trusted to select its local input path; no browser-supplied paths.
    if path.is_symlink() or not path.is_file(): raise ValueError('Expected a regular, non-symlink input file.')
    with path.open('rb') as f: raw=f.read(limit+1)
    if len(raw)>limit: raise ValueError('Input file too large.')
    return decode_text(raw)
