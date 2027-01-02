"""Mac mini Nginx reader and shared normalization. Standard library only.

Run as a local account with read access to the access log. The sender has no
remote shell, database or admin credentials, only a write-only ingest token.
"""
import hashlib
import http.client
import ipaddress
import json
import os
import re
import ssl
import sys
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

PAGES = {'home':'网站首页', 'blog':'博客', 'briefings':'简报', 'scratch':'Scratch',
         'share':'文件分享', 'server-status':'服务器状态', 'enedu':'教育资源',
         'reclip':'Reclip', 'music-fetcher':'音乐工具', 'openclaw-briefing':'每日简报',
         'other':'其他页面'}
METHODS = {'GET','HEAD','POST','PUT','DELETE','PATCH','OPTIONS','OTHER'}
STATIC = {'/favicon.ico','/apple-touch-icon.png','/apple-touch-icon-precomposed.png',
          '/robots.txt','/sitemap.xml','/server-status/status.json','/server-status/refresh.php',
          '/school-pki/issuer.crl','/school-pki/root.crl'}
SENSITIVE = {'/.env','/.git','/wp-admin','/wp-login.php','/xmlrpc.php','/phpmyadmin',
             '/actuator','/cgi-bin','/etc/passwd','/..'}
ASSET = re.compile(r'\.(?:css|js|mjs|woff2?|ico|png|jpe?g|gif|svg|webp|avif|mp[34]|map|ttf|wasm)$',re.I)
ROUTES = STATIC | SENSITIVE | {'/','/…','/static/…','/scratch/build/','/api/…','/admin/…','/console/…'}
ROUTES.update('/'+p+suffix for p in PAGES for suffix in ('/','/…'))
BROWSERS = {'','微信','QQ 浏览器','Edge','Firefox','Chrome 系','Safari','其他或未知'}
LINE = re.compile(r'^(\S+) - .*? \[([^\]]+)\] "([^"]*)" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"(.*)$')
WEEK = 604800
BATCH = 64


def route_for(path):
    # Never export user-supplied slugs, filenames, identifiers or query strings.
    path = path.split('?',1)[0].split('#',1)[0].lower()
    if path in ('/', '/index.html','/index.php'):
        return '/', 'home'
    if path in STATIC:
        return path,''
    for probe in SENSITIVE:
        if path==probe or path.startswith(probe+'/'):
            return probe,''
    if ASSET.search(path):
        return '/static/…',''
    part=path.split('/')[1] if path.startswith('/') else ''
    if part in PAGES and part not in ('home','other'):
        base='/'+part
        if path in (base,base+'/',base+'/index.php',base+'/index.html'):
            return base+'/',part
        if part=='scratch' and path in ('/scratch/build/', '/scratch/build/index.html'):
            return '/scratch/build/',part
        return base+'/…',part if path.endswith(('/','.html','.htm','.php')) else ''
    if part in ('api','admin','console'):
        return '/'+part+'/…',''
    return '/…','other' if path.endswith(('/','.html','.htm','.php')) else ''


def referring_site(value, site):
    """Store a DNS host only, never credentials, IP literals, paths or parameters."""
    if not value:
        return '直接或未提供'
    try:
        url = urlsplit(value)
        host = (url.hostname or '').rstrip('.')
        if (url.scheme not in ('http','https') or len(host)>253 or url.username is not None
                or not re.fullmatch(r'(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z][a-z0-9-]{0,62}',host)):
            return '其他或无效来源'
        return '站内跳转' if host==site else host
    except ValueError:
        return '其他或无效来源'


def browser(value):
    ua = value.lower()
    for key, title in (('micromessenger','微信'),('qqbrowser','QQ 浏览器'),('edg/','Edge'),
                       ('edgios/','Edge'),('edga/','Edge'),('firefox/','Firefox'),('fxios/','Firefox'),
                       ('chrome/','Chrome 系'),('crios/','Chrome 系'),('safari/','Safari')):
        if key in ua:
            return title
    return '其他或未知'


def parse(line, site, now):
    match = LINE.match(line)
    if not match:
        return None
    ip, date, req, status, _, ref, ua, rest = match.groups()
    try:
        stamp = int(datetime.strptime(date,'%d/%b/%Y:%H:%M:%S %z').timestamp())
        if not now-WEEK < stamp <= now+60 or '%' in ip:
            return None
        ip = ipaddress.ip_address(ip).compressed
        elapsed = re.search(r'\brt=(\d+(?:\.\d+)?)',rest)
        ms = min(86400000,round(float(elapsed[1])*1000)) if elapsed else None
    except (ValueError,OverflowError):
        return None
    parts=req.split(' ',2)
    method=parts[0] if parts[0] in METHODS else 'OTHER'
    route,page=route_for(parts[1] if len(parts)>1 else '')
    status=int(status)
    if not 100<=status<=599:
        return None
    if method!='GET' or status not in (200,304):
        page=''
    ref=referring_site(ref if ref!='-' else '',site) if page else ''
    return [stamp,ip,method,route,status,ms,page,ref,browser(ua) if page else '']


def push(config, events):
    url=urlsplit(config['origin'])
    if url.scheme!='https' or not url.hostname or url.path or url.username:
        raise ValueError('HTTPS origin required')
    ctx=ssl.create_default_context(cafile=config['ca'])
    conn=http.client.HTTPSConnection(url.hostname,url.port,timeout=10,context=ctx)
    try:
        conn.request('POST','/traffic/ingest',json.dumps(events,separators=(',',':')).encode(),
                     {'Content-Type':'application/json','Origin':config['origin'],'X-Panel':'1',
                      'X-Web-Log':config['token']})
        r=conn.getresponse()
        r.read()
        if r.status!=204:
            raise RuntimeError('Ingest HTTP '+str(r.status))
    finally:
        conn.close()


def follow(config, cursor, send=push, once=False):
    path=Path(config['log'])
    state=json.loads(cursor.read_text()) if cursor.exists() else {}
    last=0
    while True:
        with path.open('rb') as f:
            st=os.fstat(f.fileno())
            ident=f'{st.st_dev}:{st.st_ino}'
            if state.get('file')==ident and st.st_size>=state['offset']:
                f.seek(state['offset'])
            while True:
                start=f.tell()
                now=int(time.time())
                batch=[]
                for _ in range(10000):
                    pos=f.tell()
                    raw=f.readline()
                    if not raw or not raw.endswith(b'\n'):
                        f.seek(pos)
                        break
                    if len(raw)>65536:
                        continue
                    row=parse(raw.decode('utf-8','replace').rstrip('\r\n'),config['site'],now)
                    if row:
                        uid=hashlib.sha256(f'{ident}:{pos}:'.encode()+raw).hexdigest()
                        batch.append([uid,*row])
                        if len(batch)>=BATCH:
                            break
                if batch or now-last>=60:
                    send(config,batch)
                    last=now
                if f.tell()!=start:
                    state=dict(file=ident,offset=f.tell())
                    tmp=cursor.with_suffix('.tmp')
                    tmp.write_text(json.dumps(state))
                    tmp.replace(cursor)
                if len(batch)>=BATCH or f.tell()!=start:
                    continue
                if once:
                    return
                current=path.stat()
                if current.st_ino!=st.st_ino or current.st_size<f.tell():
                    break
                time.sleep(2)


if __name__=='__main__':
    os.umask(0o077)
    folder=Path(__file__).resolve().parent
    try:
        follow(json.loads((folder/'sender.json').read_text()),folder/'cursor.json')
    except Exception as exc:
        # Never include the log line, headers or token in diagnostics.
        print(datetime.now().isoformat(timespec='seconds'),type(exc).__name__,
              str(exc) if isinstance(exc,RuntimeError) else 'retry via launchd',file=sys.stderr)
        sys.exit(1)
