"""Optional HTTPS-only browser pairing. No WeChat OAuth identity is implied."""
import hashlib
import re
import secrets
import time
from collections import deque
from contextlib import closing
from pathlib import Path
from flask import g, abort, jsonify, redirect, request, render_template_string

from cards import OPERATIONS
from traffic import Traffic, label

COOKIE = '__Host-ClassControl'
LIFETIME_DAYS = 366
LIFETIME = LIFETIME_DAYS * 86400


class Mobile:
    def __init__(self, bridge, groups, rights):
        self.bridge, self.groups, self.rights = bridge, groups, rights
        self.application_times = deque()
        self.origin = ''
        try:
            origin = bridge.config.with_name('mobile.origin').read_text().strip()
        except OSError:
            return
        if not re.fullmatch(r'https://[a-z0-9-]+(?:\.[a-z0-9-]+)+', origin):
            return
        previous = bridge.config.with_name('mobile.previous')
        self.previous = previous.read_text().strip() if previous.exists() else ''
        self.origin = origin
        self.identity = 'browser@' + origin
        self.traffic = Traffic(bridge.panel.enrollment.parent, origin)
        self.traffic.enable_web(bridge.config.with_name('web-log.token'))
        self.template = Path(__file__).with_name('mobile.html').read_text().replace(
            '<!--software-->', Path(__file__).with_name('software.html').read_text()).replace(
            '<!--device-card-->', Path(__file__).with_name('device_card.html').read_text()).replace(
            '<!--traffic-->', Path(__file__).with_name('traffic.html').read_text())
        bridge.app.add_url_rule('/', 'mobile', self.page)
        bridge.app.add_url_rule('/control', 'control', self.api, methods=['POST'])
        bridge.app.before_request(self.traffic.begin)
        bridge.app.after_request(self.traffic.record)
        bridge.app.before_request(self.guard)
        bridge.app.after_request(self.headers)

    def guard(self):
        origin = 'https://' + request.host
        if request.headers.get('X-Forwarded-Proto') != 'https' or request.path not in ('/', '/control'):
            abort(404)
        if origin != self.origin:
            if origin != self.previous:
                abort(404)
            if request.path == '/' and request.method in ('GET', 'HEAD'):
                return redirect(self.origin + '/', code=302)
            return jsonify(error='入口已迁移，请重新打开公众号中的电脑控制链接并申请授权。'), 410
        if request.method == 'POST':
            if (request.headers.get('Origin') != self.origin or not request.is_json
                    or request.headers.get('X-Control') != '1'):
                abort(403)
            if not request.content_length or request.content_length > 2048:
                abort(413)

    @staticmethod
    def headers(res):
        res.headers.update({'Cache-Control':'no-store', 'X-Frame-Options':'DENY',
                            'X-Content-Type-Options':'nosniff', 'Referrer-Policy':'no-referrer',
                            'Strict-Transport-Security':'max-age=31536000',
                            'Permissions-Policy':'camera=(), microphone=(), geolocation=()'})
        return res

    def page(self):
        nonce = secrets.token_hex(16)
        res = self.bridge.app.make_response(render_template_string(self.template, nonce=nonce, handheld=True, lifetime_days=LIFETIME_DAYS))
        res.headers['Content-Security-Policy'] = (
            f"default-src 'none'; img-src data:; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        return res

    @staticmethod
    def digest(value):
        return hashlib.sha256(value.encode()).hexdigest()

    def apply(self, db, data, now):
        name = data.get('name')
        if not (isinstance(name, str) and name.isprintable() and 1 <= len(name.strip()) <= 24):
            abort(400)
        ip = request.headers.get('CF-Connecting-IP', request.remote_addr)
        times = self.application_times
        while times and times[0][0] <= now - 600:
            times.popleft()
        if len(times) >= 80 or sum(addr == ip for _, addr in times) >= 12:
            abort(429)
        db.execute("DELETE FROM users WHERE app=? AND ((scope='' AND changed<=?) OR changed<=?)",
                   (self.identity, now-86400, now-LIFETIME))
        if db.execute("SELECT count(*) FROM users WHERE app=? AND scope=''", (self.identity,)).fetchone()[0] >= 200:
            abort(429)
        times.append((now, ip))
        token = secrets.token_hex(32)
        uid = self.digest(token)
        code = str(secrets.randbelow(90000000)+10000000)
        db.execute("INSERT INTO users VALUES (?,?,?,?,'','',?,?)",
                   (self.identity, uid, name.strip(), code, now, secrets.token_hex(16)))
        self.bridge.log(db, self.identity, name.strip()+' #'+uid[:6], '浏览器申请授权')
        res = jsonify(state='pending', code=code, name=name.strip())
        res.set_cookie(COOKIE, token, max_age=LIFETIME, secure=True, httponly=True, samesite='Strict', path='/')
        return res

    def api(self):
        b, data = self.bridge, request.get_json()
        if not isinstance(data, dict):
            abort(400)
        g.traffic_op = label(data)
        op = data.get('op')
        uid = self.digest(request.cookies.get(COOKIE, ''))
        now = int(time.time())
        with b.panel.lock, closing(b.connect()) as db, db:
            row = db.execute('SELECT * FROM users WHERE app=? AND uid=?', (self.identity, uid)).fetchone()
            if row and row['changed'] <= now - (LIFETIME if row['scope'] else 86400):
                db.execute('DELETE FROM users WHERE uid=?', (uid,))
                b.pending.pop(uid, None)
                b.software.revoke(uid)
                row = None
            if row and row['scope']:
                g.traffic_actor = row['name']
            if op == 'leave':
                if row:
                    db.execute('DELETE FROM users WHERE uid=?', (uid,))
                    b.pending.pop(uid, None)
                    b.software.revoke(uid)
                    b.log(db, self.identity, row['name']+' #'+uid[:6], '解除浏览器绑定')
                res = jsonify(state='new')
                res.delete_cookie(COOKIE, secure=True, httponly=True, samesite='Strict', path='/')
                return res
            if not row:
                if op == 'apply':
                    return self.apply(db, data, now)
                if op == 'view':
                    return jsonify(state='new')
                abort(403)
            if not row['scope']:
                if op != 'view':
                    abort(403)
                return jsonify(state='pending', code=row['code'], name=row['name'])
            # Count the first successful data request on entry, never a timer refresh.
            if data.get('entered') is True:
                if op=='view':
                    g.traffic_page='power'
                elif op=='software' and data.get('command')=='state':
                    g.traffic_page='software'
                elif op=='traffic' and self.is_admin(row):
                    g.traffic_page='traffic'
            if op != 'traffic':
                return self.authorized(db, row, data)
            if not self.is_admin(row):
                abort(403)
            g.reading_report = True
        # Reporting uses its own database and never holds the classroom lock.
        return self.traffic.report(data)

    def is_admin(self, row):
        rights = row['rights'].split(',')
        return row['scope']=='all' and 'superadmin' in rights and all(r in rights for r in self.rights)

    def authorized(self, db, row, data):
        b, p = self.bridge, self.bridge.panel
        uid, rights, scope = row['uid'], row['rights'].split(','), row['scope']
        admin = self.is_admin(row)
        if data.get('op') == 'renameRouter':
            if not admin:
                abort(403)
            return b.rename_router(db, data, row['name']+' #'+uid[:6], self.identity)
        rights = [r for r in rights if r in self.rights]
        p.last_view = p.now()
        unrestricted = scope == 'all'
        grouped = unrestricted or scope in self.groups
        if unrestricted:
            rows = p.devices
        elif grouped:
            rows = p.group_devices(scope)
        else:
            rows = {scope: p.devices.get(scope)}
        if data.get('op') == 'software':
            # Share exactly the roster resolved for power controls, never a client-supplied scope.
            return b.software.handle(db, uid, row['name']+' #'+uid[:6], self.identity, data,
                                     allowed=rows, scope=scope if grouped else 'single',
                                     valid_until=row['changed']+LIFETIME, can_publish=admin)
        devices = {self.digest(uid+d['id'])[:24]: d for d in rows.values() if d and not d['disabled']}
        op = data.get('op')
        if op == 'editDevice':
            if not admin:
                abort(403)
            key = data.get('key')
            d = devices.get(key) if isinstance(key, str) else None
            if not d:
                abort(404)
            if 'previous' not in data:
                abort(400)
            before = (d['name'], p.membership(d), p.screen_mode(d))
            error = p.update_enrollment(d, data)
            if error:
                return error
            after = (d['name'], p.membership(d), p.screen_mode(d))
            if before != after:
                def label(state):
                    name, group, mode = state
                    section = dict(south='智慧屏南楼',north='智慧屏北楼',unknown='智慧屏楼栋待定',
                                   normal='普通电脑',auto='自动识别')
                    return name+'（'+self.groups[group]+(' · '+section[mode] if group=='teachers' and mode!='auto' else '')+'）'
                b.log(db, self.identity, row['name']+' #'+uid[:6],
                      f'改名与分组 · {label(before)}→ {label(after)}')
            return jsonify(ok=True, name=after[0], group=after[1])
        if op in OPERATIONS:
            if not admin:
                abort(403)
            return p.cards.command(db, devices, data, op, uid, row['name']+' #'+uid[:6],
                                   self.identity, operator=row['name'])
        if op == 'view':
            items = []
            # Authorized teacher views get only the router number, never its IP or MAC.
            teacher_view = unrestricted or scope=='teachers'
            numbers = [ip.rsplit('.',1)[1] for ip in p.teacher_networks()] if teacher_view else None
            for key, d in devices.items():
                p.refresh(d)
                item = dict(key=key, name=d['name'])
                if teacher_view and p.membership(d)=='teachers':
                    item['building']=p.screen_building(d)
                    if admin:item['screenMode']=p.screen_mode(d)
                if d.get('routed'):
                    item['routed']=True
                    if teacher_view and p.membership(d)=='teachers':
                        item['routerNumber']=p.newcomers[d['id']]['ip'].rsplit('.',1)[1]
                if unrestricted:
                    item['group'] = p.membership(d)
                if 'status' in rights:
                    item.update(p.cards.metadata(d, admin))
                    item.update(online=p.online(d), managed=p.managed(d),
                                busy=bool(d['job'] or p.rollout.busy(d)), note=d['note'])
                    if admin:
                        item.update(version=p.rollout.record(d).get('version',''),
                                    update=p.rollout.status(d,item['managed']))
                items.append(item)
            return jsonify(state='ready', name=row['name'], scope=b.scope_name(scope), superadmin=admin,
                           groups=self.groups if unrestricted else None,
                           routerNames=b.router_names(db) if teacher_view else {},
                           teacherRouters=numbers, grouped=grouped, rights=rights, rows=items, fresh=p.now()-p.checked_at < 25)
        if op == 'cancel':
            b.pending.pop(uid, None)
            return jsonify(ok=True)
        if op == 'confirm':
            item = b.pending.pop(uid, None)
            if (not item or item['until'] < time.monotonic() or item['revision'] != row['revision']
                    or item['ticket'] != data.get('ticket')):
                abort(409)
            action, key = item['action'], item['key']
        elif op == 'prepare':
            action, key = data.get('action'), data.get('key')
        else:
            abort(400)
        if action not in ('wake', 'shutdown', 'restart') or action not in rights:
            abort(403)
        if key == 'all' and grouped:
            selected = list(devices.values())
            title = b.scope_name(scope)
        elif unrestricted and isinstance(key, str) and key in self.groups:
            selected = [d for d in devices.values() if p.membership(d) == key]
            title = self.groups[key]
        elif isinstance(key, str) and key in devices:
            selected = [devices[key]]
            title = selected[0]['name']
        else:
            abort(403)
        targets = p.power_targets(action, selected)
        snapshot = sorted((d['id'], d['name']) for d in targets)
        if not snapshot:
            return jsonify(error='没有可执行的电脑。请核对在线状态、客户端和正在进行的任务。'), 409
        desc = self.rights[action] + ' · ' + title
        who = row['name'] + ' #' + uid[:6]
        if op == 'prepare':
            ticket = secrets.token_hex(24)
            b.pending[uid] = dict(ticket=ticket, action=action, key=key, targets=snapshot,
                                  revision=row['revision'], until=time.monotonic()+60)
            b.log(db, self.identity, who, desc + ' · 待确认')
            return jsonify(ticket=ticket, names=[d['name'] for d in targets], total=len(selected), title=desc)
        if snapshot != item['targets']:
            b.log(db, self.identity, who, desc + ' · 清单变更，已取消')
            abort(409)
        count = p.queue_power(action, targets, 'mobile-'+uid[:8])
        b.log(db, self.identity, who, desc + f' · 提交 {count}/{len(targets)} 台')
        return jsonify(count=count, total=len(targets))
