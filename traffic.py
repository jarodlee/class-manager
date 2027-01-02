"""Bounded access events. Store exact IP only for unattributed requests. No raw request bodies, URLs or cookies."""
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import sqlite3
import threading
import time
from contextlib import closing
from urllib.parse import urlsplit

import web_log
from web_log import referring_site, browser
from flask import abort, g, jsonify, request

LIMIT = 200000
WEEK = 7 * 86400
WINDOWS = {'1h': (3600, 300), '24h': (86400, 3600), '7d': (WEEK, 21600)}
FILTERS = {'all': '', 'important': " AND kind!='poll'", 'review': " AND kind='review'",
           'pages': " AND page!=''",
           'errors': ' AND status >= 400'}
OPS = {'view':'状态轮询', 'apply':'申请授权', 'leave':'解除绑定', 'prepare':'请求确认',
       'cancel':'取消操作', 'confirm':'确认操作', 'shot':'单次截图', 'shotPlan':'截图预览',
       'shotGroup':'分组截图', 'picture':'查看截图', 'thumbnail':'缩略图',
       'renameRouter':'路由器改名', 'editDevice':'改名与分组', 'traffic':'访问简报'}
COMMANDS = {'state':'软件轮询', 'launch':'打开软件', 'key':'方向键', 'volume':'音量控制',
            'configure':'软件配置', 'publish':'下发更新'}
PUBLIC_PATHS = {'/', '/control', '/favicon.ico', '/robots.txt', '/sitemap.xml'}
PRIVATE_PATHS = {'/wechat','/class-manager/wechat','/software/api','/state','/action',
                 '/login','/traffic','/traffic/data','/agent','/software','/admin'}
PROBE = re.compile(r'(^|/)(\.env|\.git|wp-admin|wp-login\.php|xmlrpc\.php|phpmyadmin|'
                   r'actuator|cgi-bin|\.\.|etc/passwd)([./]|$)', re.I)


def endpoint(path):
    if path in PUBLIC_PATHS:
        return path, ''
    if path in PRIVATE_PATHS:
        return path, '非公开路径'
    match = PROBE.search(path)
    if match:
        return '/' + match[2].lower(), '疑似探测'
    return '/…', '未知路径'


def label(data):
    op = data.get('op')
    if op == 'software':
        return COMMANDS.get(str(data.get('command')), '软件请求')
    return OPS.get(str(op), '未知操作')


def source():
    peer = request.remote_addr or ''
    trusted = peer in ('127.0.0.1', '::1')
    addr = request.headers.get('CF-Connecting-IP', '') if trusted else peer
    country = request.headers.get('CF-IPCountry', '') if trusted else ''
    if not re.fullmatch('[A-Z]{2}', country):
        country = ''
    try:
        ip = ipaddress.ip_address(addr)
        if '%' in addr:
            raise ValueError()
    except ValueError:
        return '', '未知', ''
    mask = (str(ip).rsplit('.', 1)[0]+'.*' if ip.version == 4
            else str(ipaddress.ip_network((ip, 48), strict=False)))
    return ip.compressed, mask, country


class Traffic:
    def __init__(self, folder, origin):
        self.path = folder / 'traffic.sqlite'
        self.origin = origin
        self.site = urlsplit(origin).hostname or ''
        self.lock = threading.Lock()
        self.dropped = 0
        self.cached = {}
        self.last_clean = 0
        self.edge = None
        self.web = None
        self.is_web = False
        self.sync = 0
        brief = folder/'edge-brief.json'
        if brief.exists():
            try:
                data = json.loads(brief.read_text())
                series = data.get('series')
                if (self.site and data.get('site') == self.site and isinstance(series, list)
                        and 2 <= len(series) <= 48 and all(isinstance(x, list) and len(x) == 2
                        and all(type(n) is int and n >= 0 for n in x) for x in series)
                        and all(type(data.get(k)) is int for k in ('start', 'end', 'requests'))
                        and isinstance(data.get('description'), str)):
                    self.edge = data
            except (OSError, ValueError, AttributeError):
                logging.warning('Invalid optional edge brief')
        with closing(self.connect()) as db, db:
            db.execute('PRAGMA journal_mode=WAL')
            db.executescript("""
                CREATE TABLE IF NOT EXISTS meta(site TEXT PRIMARY KEY, since INTEGER, salt BLOB);
                CREATE TABLE IF NOT EXISTS events(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, site TEXT, stamp INTEGER, method TEXT,
                    route TEXT, operation TEXT, status INTEGER, ms INTEGER, kind TEXT, reason TEXT,
                    masked TEXT, source TEXT, country TEXT, actor TEXT);
                CREATE INDEX IF NOT EXISTS traffic_time ON events(site,stamp);
            """)
            # Old records have only masks and a source tag. Never guess a historical IP.
            columns = {row['name'] for row in db.execute('PRAGMA table_info(events)')}
            db.execute('BEGIN IMMEDIATE')
            for field in ('visitor_ip','page','referrer','browser'):
                if field not in columns:
                    db.execute(f"ALTER TABLE events ADD COLUMN {field} TEXT NOT NULL DEFAULT ''")
            if 'page' not in columns:
                db.execute("UPDATE events SET page='home' WHERE method='GET' AND route='/' AND status=200")
            db.execute("CREATE INDEX IF NOT EXISTS traffic_pages ON events(site,stamp) WHERE page!=''")
            db.execute('INSERT OR IGNORE INTO meta VALUES (?,?,?)',
                       (self.site, int(time.time()), secrets.token_bytes(32)))
            self.since, self.salt = db.execute('SELECT since,salt FROM meta WHERE site=?', (self.site,)).fetchone()
            self.clean(db, int(time.time()))

    def enable_web(self, token_file):
        if not token_file.exists():
            return
        secret = token_file.read_text().strip()
        if not re.fullmatch('[a-f0-9]{64}',secret):
            raise ValueError('Invalid web log token')
        folder = self.path.parent/'mac-web'
        folder.mkdir(mode=0o700,exist_ok=True)
        web = Traffic(folder,'https://mac-mini')
        web.is_web = True
        with closing(web.connect()) as db, db:
            if 'event_key' not in {r['name'] for r in db.execute('PRAGMA table_info(events)')}:
                db.execute('ALTER TABLE events ADD COLUMN event_key TEXT')
            db.execute('CREATE UNIQUE INDEX IF NOT EXISTS web_dedupe ON events(event_key)')
        self.web_token = secret
        self.web = web

    def ingest(self):
        if not self.web:
            abort(404)
        token=request.headers.get('X-Web-Log','')
        if not token.isascii() or not secrets.compare_digest(token,self.web_token):
            abort(403)
        rows=request.get_json()
        if not isinstance(rows,list) or len(rows)>web_log.BATCH:
            abort(400)
        now=int(time.time())
        web=self.web
        try:
            entries=[web.web_entry(r,now) for r in rows]
        except (TypeError,ValueError):
            abort(400)
        with web.lock, closing(web.connect()) as db, db:
            db.executemany('''INSERT INTO events(event_key,site,stamp,method,route,operation,status,ms,
                kind,reason,masked,source,country,actor,visitor_ip,page,referrer,browser)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(event_key) DO NOTHING''',entries)
            if now-web.last_clean>=60 or entries:
                web.clean(db,now)
            web.sync=now
        return '',204

    def web_entry(self, row, now):
        if not isinstance(row,list):
            abort(400)
        uid,stamp,addr,method,route,status,ms,page,ref,client=row
        if (not all(isinstance(v,str) for v in (uid,addr,method,route,page,ref,client))
                or not re.fullmatch('[a-f0-9]{64}',uid) or type(stamp)!=int or not now-WEEK-120<stamp<=now+120
                or type(status)!=int or not 100<=status<=599 or method not in web_log.METHODS
                or (ms is not None and (type(ms)!=int or not 0<=ms<=86400000))
                or '%' in addr or route not in web_log.ROUTES
                or (page and (page not in web_log.PAGES or method!='GET' or status not in (200,304)))
                or client not in web_log.BROWSERS or (ref not in ('','站内跳转','其他或无效来源','直接或未提供')
                and referring_site('https://'+ref,self.site)!=ref)):
            abort(400)
        ip=ipaddress.ip_address(addr)
        network='本机' if ip.is_loopback else '内网' if ip.is_private else '外网'
        tag=hmac.new(self.salt,ip.compressed.encode(),hashlib.sha256).hexdigest()[:16]
        reason=('服务错误' if status>=500 else '疑似探测' if route in web_log.SENSITIVE
                else '拒绝或限流' if status in (401,403,429) else '无效请求' if status==400
                else '未知路径' if route=='/…' and status==404 else '')
        kind='review' if reason else 'poll' if route=='/server-status/status.json' else 'normal'
        return (uid,self.site,stamp,method,route,web_log.PAGES.get(page,''),status,ms,kind,reason,
                '',tag,network,'',ip.compressed,page,ref,client)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=0.3)
        db.row_factory = sqlite3.Row
        return db

    def clean(self, db, now):
        db.execute('DELETE FROM events WHERE stamp < ?', (now-WEEK,))
        db.execute('DELETE FROM events WHERE id <= (SELECT max(id) FROM events)-?', (LIMIT,))
        self.last_clean = now

    def begin(self):
        if 'https://'+request.host == self.origin:
            g.traffic_start = time.monotonic()

    def record(self, response):
        if not hasattr(g, 'traffic_start') or (getattr(g,'reading_report',False)
                and response.status_code == 200 and not getattr(g,'traffic_page','')):
            return response
        try:
            self.write(response.status_code)
        except Exception as exc:
            # Logging must not make a successful command look like a failure.
            self.dropped += 1
            if self.dropped in (1, 100, 1000):
                logging.warning('Access log write failed (%s). Dropped %d events', type(exc).__name__, self.dropped)
        return response

    def write(self, status):
        now = int(time.time())
        elapsed = max(0, int((time.monotonic()-g.traffic_start)*1000))
        route, reason = endpoint(request.path)
        op = getattr(g, 'traffic_op', '')
        actor = getattr(g, 'traffic_actor', '')
        method = request.method if request.method in ('GET','POST','HEAD','OPTIONS','PUT','DELETE','PATCH') else 'OTHER'
        if status >= 500:
            reason = '服务错误'
        elif status in (401,403,413,429):
            reason = {401:'未授权',403:'拒绝访问',413:'请求过大',429:'触发限流'}[status]
        elif request.path == '/control' and status == 400:
            reason = '无效请求'
        kind = 'review' if reason else 'normal'
        page = getattr(g,'traffic_page','') if status==200 else ''
        referrer = ''
        if method=='GET' and route=='/' and status==200:
            page='home'
            referrer=referring_site(request.headers.get('Referer',''),self.site)
        client = browser(request.headers.get('User-Agent','')) if page else ''
        if page:
            op = {'home':'控制首页','power':'电源控制','software':'软件控制','traffic':'访问简报'}[page]
        elif not reason and status == 200 and op in ('状态轮询','软件轮询'):
            kind = 'poll'
        ip, masked, country = source()
        tag = hmac.new(self.salt, ip.encode(), hashlib.sha256).hexdigest()[:16] if ip else ''
        with closing(self.connect()) as db, db:
            inserted = db.execute('''INSERT INTO events(site,stamp,method,route,operation,status,ms,kind,reason,
                          masked,source,country,actor,visitor_ip,page,referrer,browser)
                          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                       (self.site,now,method,route,op,status,elapsed,kind,reason,masked,tag,country,actor,
                        '' if actor else ip,page,referrer,client))
            if now-self.last_clean >= 60 or inserted.lastrowid % 500 == 0:
                self.clean(db, now)

    def summarize(self, db, window, now):
        seconds, step = WINDOWS[window]
        lower = now-seconds+1
        clause = ' FROM events WHERE site=? AND stamp>=? AND stamp<=?'
        params = (self.site, lower, now)
        totals = dict(db.execute("""SELECT count(*) AS requests, count(distinct nullif(source,'')) AS sources,
            count(*) FILTER(WHERE status>=500) AS faults, count(*) FILTER(WHERE status IN (401,403,429)) AS denied,
            count(*) FILTER(WHERE kind='review') AS review, count(*) FILTER(WHERE kind='poll') AS polls,
            count(*) FILTER(WHERE status BETWEEN 400 AND 499) AS clientErrors,
            count(*) FILTER(WHERE status BETWEEN 300 AND 399) AS redirects"""+clause, params).fetchone())
        series = [[lower+i*step,0,0] for i in range(seconds//step)]
        for bucket, hits, review in db.execute("SELECT (stamp-?)/?, count(*), sum(kind='review')"+
                                                clause+' GROUP BY 1', (lower,step,*params)):
            series[bucket][1:] = [hits,review]
        top = [dict(row) for row in db.execute("""SELECT masked,country,max(visitor_ip) AS ip,substr(source,1,5) AS tag,
                    count(*) AS hits,sum(kind='review') AS review"""+clause+
                    " GROUP BY source ORDER BY hits DESC LIMIT 5", params)]
        paths = [dict(r) for r in db.execute("""SELECT method,route,count(*) AS hits,
            count(distinct nullif(source,'')) AS sources,sum(status>=400) AS errors"""+clause+
            " GROUP BY method,route ORDER BY hits DESC,route,method LIMIT 10",params)]
        visits = clause+" AND page!=''"
        pages = {r['page']:dict(r) for r in db.execute("""SELECT page,count(*) AS hits,
            count(distinct nullif(source,'')) AS sources,max(stamp) AS latest"""+visits+
            " GROUP BY page",params)}
        for page, stats in pages.items():
            only = visits+' AND page=?'
            for field in ('country','browser','referrer'):
                if field=='referrer' and page!='home' and not self.is_web:
                    continue
                stats[field] = [dict(r) for r in db.execute(f"SELECT {field} AS label,count(*) AS hits"+
                    only+f" GROUP BY {field} ORDER BY hits DESC,label LIMIT 8",(*params,page))]
            stats['addresses'] = [dict(r) for r in db.execute("""SELECT max(masked) AS masked,
                max(visitor_ip) AS ip,substr(source,1,5) AS tag,count(*) AS hits"""+only+
                " GROUP BY source ORDER BY hits DESC,tag LIMIT 8",(*params,page))]
        return dict(totals, series=series, top=top, paths=paths, pages=pages, stamp=now)

    def report(self, args):
        site=args.get('site','panel')
        if site not in ('panel','web'):
            abort(400)
        if site=='web' and not self.is_web:
            if not self.web:
                abort(404)
            return self.web.report(args)
        window = args.get('window','24h')
        mode = args.get('filter','all')
        if not isinstance(window,str) or window not in WINDOWS or not isinstance(mode,str) or mode not in FILTERS:
            abort(400)
        now = int(time.time())
        with self.lock, closing(self.connect()) as db:
            if now-self.last_clean >= 60:
                with db:
                    self.clean(db, now)
            summary = self.cached.get(window)
            if not summary or now-summary['stamp'] >= 10:
                # Page totals and the corresponding percentages must use the same snapshot.
                db.execute('BEGIN')
                summary = self.cached[window] = self.summarize(db, window, now)
            rows = db.execute("""SELECT id,stamp,method,route,operation,status,ms,kind,reason,
                       masked,visitor_ip AS ip,substr(source,1,5) AS tag,country,actor,page,referrer,browser FROM events
                       WHERE site=? AND stamp>=?""" + FILTERS[mode] + ' ORDER BY id DESC LIMIT 100',
                       (self.site, now-WINDOWS[window][0]+1)).fetchall()
            return jsonify(site=self.site, since=self.since, now=now, dropped=self.dropped,
                           webEnabled=self.is_web or self.web is not None, lastSync=self.sync,
                           pageNames=web_log.PAGES if self.is_web else None,
                           summary=summary, rows=[dict(r) for r in reversed(rows)], edge=self.edge)
