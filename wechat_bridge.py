"""WeChat Official Account safe-mode callback, isolated from the LAN Flask app."""
from mobile import Mobile, LIFETIME, LIFETIME_DAYS
from software import Software
from cards import OPERATIONS
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import struct
import time
from contextlib import closing
from pathlib import Path
from xml.etree import ElementTree as ET

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from flask import Flask, Response, abort, jsonify, render_template, request

PATH = '/class-manager/wechat'
GROUPS = {'students': '学生电脑', 'teachers': '教师电脑', 'ungrouped': '未分组'}
RIGHTS = {'status': '状态', 'wake': '开机', 'restart': '重启', 'shutdown': '关机'}
HELP = ('发送「申请授权 姓名」，请管理员核对编号。\n'
        '授权后可发「我的权限」「电脑状态」「开机 A1」「重启 教师机」「学生电脑关机」。'
        '「全部」只包括已授权范围。关机、重启和整组操作需要确认。')
ACTIONS = {'开机': 'wake', '关机': 'shutdown', '重启': 'restart', '状态': 'status'}
COMMAND = re.compile(r'(开机|关机|重启|状态)\s*(.{1,30})|(.{1,30}?)\s*(开机|关机|重启|状态)')


def xml(data):
    if b'\x00' in data or b'<!DOCTYPE' in data or b'<!ENTITY' in data:
        raise ValueError
    node = ET.fromstring(data.decode('utf-8'))
    if node.tag != 'xml':
        raise ValueError
    return node


def encode(fields):
    node = ET.Element('xml')
    for k, v in fields.items():
        ET.SubElement(node, k).text = str(v)
    return ET.tostring(node, encoding='utf-8')


class Account:
    def __init__(self, cfg):
        self.token = cfg['token']
        self.appid = cfg['appid']
        if not (re.fullmatch(r'[A-Za-z0-9]{3,32}', self.token)
                and re.fullmatch(r'wx[0-9A-Za-z]{16}', self.appid)
                and re.fullmatch(r'[A-Za-z0-9+/]{43}', cfg['encoding_aes_key'])):
            raise ValueError
        key = base64.b64decode(cfg['encoding_aes_key'] + '=', validate=True)
        self.cipher = Cipher(algorithms.AES(key), modes.CBC(key[:16]))

    def signature(self, *parts):
        # The signature algorithm is mandated by the Official Account protocol.
        return hashlib.sha1(''.join(sorted((self.token, *parts))).encode()).hexdigest()

    def seal(self, data):
        payload = secrets.token_bytes(16) + struct.pack('>I', len(data)) + data + self.appid.encode()
        pad = padding.PKCS7(256).padder()
        enc = self.cipher.encryptor()
        return base64.b64encode(enc.update(pad.update(payload) + pad.finalize()) + enc.finalize()).decode()

    def unseal(self, value):
        raw = base64.b64decode(value, validate=True)
        dec = self.cipher.decryptor()
        pad = padding.PKCS7(256).unpadder()
        data = pad.update(dec.update(raw) + dec.finalize()) + pad.finalize()
        length = struct.unpack('>I', data[16:20])[0]
        if not hmac.compare_digest(data[20 + length:], self.appid.encode()):
            raise ValueError
        return data[20:20 + length]

    def receive(self):
        ts = request.args.get('timestamp', '')
        nonce = request.args.get('nonce', '')
        if not (re.fullmatch(r'[0-9]{10}', ts) and abs(time.time() - int(ts)) <= 120
                and re.fullmatch(r'[a-zA-Z0-9_-]{1,128}', nonce)):
            raise ValueError
        if request.method == 'GET':
            echo = request.args.get('echostr', '')
            if not (re.fullmatch(r'[a-zA-Z0-9_-]{1,256}', echo)
                    and hmac.compare_digest(request.args.get('signature', ''), self.signature(ts, nonce))):
                raise ValueError
            return echo
        if request.method != 'POST' or request.args.get('encrypt_type') != 'aes':
            raise ValueError
        value = xml(request.get_data()).findtext('Encrypt') or ''
        if not value or not hmac.compare_digest(request.args.get('msg_signature', ''), self.signature(ts, nonce, value)):
            raise ValueError
        message = xml(self.unseal(value))
        if abs(time.time() - int(message.findtext('CreateTime') or '0')) > 120:
            raise ValueError
        for key in ('FromUserName', 'ToUserName'):
            if not re.fullmatch(r'[-_a-zA-Z0-9]{1,128}', message.findtext(key) or ''):
                raise ValueError
        return message

    def reply(self, msg, text):
        ts, nonce = str(int(time.time())), secrets.token_hex(10)
        value = self.seal(encode(dict(ToUserName=msg.findtext('FromUserName'),
                                      FromUserName=msg.findtext('ToUserName'),
                                      CreateTime=ts, MsgType='text', Content=text)))
        data = encode(dict(Encrypt=value, MsgSignature=self.signature(ts, nonce, value),
                           TimeStamp=ts, Nonce=nonce))
        return Response(data, mimetype='application/xml')


class Bridge:
    def __init__(self, panel):
        self.panel = panel
        self.config = Path(os.environ.get('WOL_CONFIG', '/etc/wolpanel')) / 'wechat.json'
        self.db = panel.enrollment.with_name('wechat.sqlite')
        self.pending = {}
        self.app = Flask('wechat_callback', static_folder=None)
        self.app.config['MAX_CONTENT_LENGTH'] = 65536
        self.app.add_url_rule(PATH, view_func=self.callback, methods=['GET', 'POST'])
        brand = dict(title='机房电源控制台', owner='Class Manager', email='', logo='')
        settings = self.config.with_name('brand.json')
        if settings.is_file():
            values = json.loads(settings.read_text(encoding='utf-8'))
            for field in ('title', 'owner', 'email'):
                if values.get(field):
                    brand[field] = values[field]
        logo = self.config.with_name('school.png')
        if logo.is_file():
            brand['logo'] = 'data:image/png;base64,' + base64.b64encode(logo.read_bytes()).decode()
        for site in (panel.app, self.app):
            site.jinja_env.globals.update(brand=brand, copyright_year=lambda: time.strftime('%Y'))
        self.software = Software(self)
        self.mobile = Mobile(self, GROUPS, RIGHTS)
        panel.app.add_url_rule('/software/api', view_func=self.software_api, methods=['POST'])
        panel.app.add_url_rule('/wechat', view_func=self.admin)
        panel.app.add_url_rule('/wechat/access', view_func=self.access, methods=['POST'])

    def account(self):
        try:
            return Account(json.loads(self.config.read_text()))
        except (OSError, TypeError, KeyError, ValueError):
            return None

    def connect(self):
        db = sqlite3.connect(self.db, timeout=1)
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                app TEXT, uid TEXT, name TEXT, code TEXT, scope TEXT, rights TEXT,
                changed INTEGER, revision TEXT, PRIMARY KEY (app, uid));
            CREATE TABLE IF NOT EXISTS seen (uid TEXT, msg TEXT, stamp INTEGER, PRIMARY KEY (uid, msg));
            CREATE TABLE IF NOT EXISTS router_names (gateway TEXT PRIMARY KEY, name TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS audit (app TEXT, stamp INTEGER, who TEXT, detail TEXT);
        """)
        return db

    @staticmethod
    def log(db, app, who, detail):
        db.execute('INSERT INTO audit VALUES (?,?,?,?)', (app, int(time.time()), who, detail))
        db.execute('DELETE FROM audit WHERE rowid <= (SELECT rowid FROM audit ORDER BY rowid DESC LIMIT 1 OFFSET 500)')

    def router_names(self, db=None):
        """Expose only aliases of the current teacher networks, keyed by router number."""
        if db is None:
            with closing(self.connect()) as conn:
                return self.router_names(conn)
        names = dict(db.execute('SELECT gateway, name FROM router_names'))
        return {ip.rsplit('.', 1)[1]: names[ip] for ip in self.panel.teacher_networks() if ip in names}

    def rename_router(self, db, data, who, app):
        number, value = data.get('number'), data.get('name')
        if not isinstance(value, str) or not value.isprintable() or len(value.strip()) > 30:
            return jsonify(error='请输入不超过 30 个字符的名称，或留空恢复默认。'), 400
        name = value.strip()
        matches = [ip for ip in self.panel.teacher_networks() if ip.rsplit('.', 1)[1] == number]
        if len(matches) != 1:
            return jsonify(error='路由器分区已变化，请刷新后重试。'), 409
        gateway = matches[0]
        row = db.execute('SELECT name FROM router_names WHERE gateway=?', (gateway,)).fetchone()
        previous = row['name'] if row else ''
        if data.get('previous') != previous:
            return jsonify(error='名称已被修改，请关闭窗口后重新打开。'), 409
        if previous != name:
            if name:
                db.execute('INSERT OR REPLACE INTO router_names VALUES (?,?)', (gateway, name))
            else:
                db.execute('DELETE FROM router_names WHERE gateway=?', (gateway,))
            self.log(db, app, who, f"路由器 {number} 改名 · {previous or '默认'} → {name or '默认'}")
        return jsonify(ok=True, name=name)

    def software_api(self):
        data = request.get_json()
        name = '内网管理员 · ' + request.remote_addr
        app = self.mobile.identity if self.mobile.origin else ''
        with self.panel.lock, closing(self.connect()) as db, db:
            if isinstance(data, dict) and data.get('command') == 'renameRouter':
                return self.rename_router(db, data, name, app)
            if isinstance(data, dict) and data.get('command') in OPERATIONS:
                if not request.local_mac:
                    abort(403)
                return self.panel.cards.command(db, self.panel.devices, data, data['command'],
                                                name, name, app, operator='内网管理员')
            return self.software.handle(db, name, name, app, data, can_publish=request.local_mac)

    def admin(self):
        p, account = self.panel, self.account()
        app = self.mobile.identity if self.mobile.origin else (account.appid if account else '')
        with p.lock, closing(self.connect()) as db:
            users = db.execute("""SELECT * FROM users WHERE app=? AND (scope!='' OR changed>?) AND changed>?
                                ORDER BY scope!='',changed DESC""", (app, time.time()-86400, time.time()-LIFETIME if self.mobile.origin else 0)).fetchall()
            audit = db.execute("""SELECT datetime(stamp,'unixepoch','localtime') AS date,who,detail
                                FROM audit WHERE app=? ORDER BY rowid DESC LIMIT 40""", (app,)).fetchall()
            devices = {k: d['name'] for k, d in p.devices.items() if not d['disabled']}
            return render_template('index.html', local=request.local_mac, release=p.rollout.version,
                                   group='wechat', label='微信授权', ready=bool(app), mobile=self.mobile.origin, lifetime_days=LIFETIME_DAYS, users=users,
                                   groups=GROUPS, devices=devices, rights=RIGHTS, audit=audit)

    def access(self):
        account = self.account()
        if not account and not self.mobile.origin:
            abort(409)
        data = request.get_json()
        if not isinstance(data, dict) or not isinstance(data.get('revision'), str):
            abort(400)
        app, p = self.mobile.identity if self.mobile.origin else account.appid, self.panel
        with p.lock, closing(self.connect()) as db, db:
            row = db.execute('SELECT * FROM users WHERE app=? AND revision=?',
                             (app, data['revision'])).fetchone()
            if not row or (not row['scope'] and row['changed'] < time.time()-86400):
                abort(409)
            if self.mobile.origin and row['changed'] <= time.time()-LIFETIME:
                abort(409)
            uid = row['uid']
            if data.get('remove') is True:
                db.execute('DELETE FROM users WHERE uid=?', (uid,))
                detail = '撤销授权' if row['scope'] else '驳回申请'
            else:
                name, scope, rights = (data.get(k) for k in ('name', 'scope', 'rights'))
                if not (isinstance(name, str) and 1 <= len(name.strip()) <= 24 and name.isprintable()
                        and isinstance(scope, str) and (scope in GROUPS or (self.mobile.origin and scope == 'all') or
                            (scope in p.devices and not p.devices[scope]['disabled']))
                        and isinstance(rights, list) and rights
                        and all(isinstance(r, str) and r in RIGHTS for r in rights)):
                    abort(400)
                if not row['scope'] and data.get('code') != row['code']:
                    abort(403)
                allowed = [r for r in RIGHTS if r in rights]
                if data.get('superadmin') is True:
                    if not self.mobile.origin or scope != 'all' or len(allowed) != len(RIGHTS):
                        abort(400)
                    allowed.append('superadmin')
                db.execute("""UPDATE users SET name=?,scope=?,rights=?,changed=?,revision=?,code=''
                             WHERE uid=?""", (name.strip(), scope, ','.join(allowed),
                                               row['changed'] if self.mobile.origin else int(time.time()),
                                               secrets.token_hex(16), uid))
                detail = '授权给 ' + name.strip() + ' · ' + self.scope_name(scope) + ' · ' + '、'.join(RIGHTS.get(r,'超级管理员') for r in allowed)
            self.pending.pop(uid, None)
            self.software.revoke(uid)
            self.log(db, app, '管理员 · ' + row['name'] + ' #'+uid[:6], detail)
        return jsonify(ok=True)

    def scope_name(self, scope):
        if self.mobile.origin and scope == 'all':
            return '全部电脑'
        return GROUPS.get(scope) or self.panel.devices.get(scope, {}).get('name', '设备已移除')

    def callback(self):
        account = self.account()
        if not account:
            return 'unavailable', 503
        try:
            msg = account.receive()
        except (ET.ParseError, ValueError, TypeError, struct.error, LookupError):
            abort(403)
        if isinstance(msg, str):
            return Response(msg, mimetype='text/plain')
        app = account.appid
        uid = hashlib.sha256((app + '/' + msg.findtext('FromUserName')).encode()).hexdigest()
        kind = msg.findtext('MsgType')
        if kind == 'event' and msg.findtext('Event') == 'unsubscribe':
            with self.panel.lock, closing(self.connect()) as db, db:
                if db.execute('DELETE FROM users WHERE uid=?', (uid,)).rowcount:
                    self.log(db, app, '#'+uid[:6], '取消关注，撤销授权')
                self.pending.pop(uid, None)
            return 'success'
        text = (msg.findtext('Content') or '').strip()
        msgid = msg.findtext('MsgId') or ''
        if kind != 'text' or not re.fullmatch('[0-9]{1,32}', msgid) or not 0 < len(text) <= 80:
            return 'success'
        if text in ('机房帮助', '电脑帮助'):
            return account.reply(msg, HELP)
        apply = re.fullmatch(r'申请授权(?:\s+(.{1,24}))?', text)
        confirm = re.fullmatch(r'确认\s*([0-9]{6})', text)
        match = COMMAND.fullmatch(text)
        if not (apply or confirm or match or text in ('我的权限', '取消')):
            return 'success'
        with self.panel.lock, closing(self.connect()) as db, db:
            now = int(time.time())
            db.execute('DELETE FROM seen WHERE stamp<?', (now-300,))
            if not db.execute('INSERT OR IGNORE INTO seen VALUES (?,?,?)', (uid, msgid, now)).rowcount:
                return 'success'
            # Commit replay protection before the first possible hardware effect.
            db.commit()
            row = db.execute('SELECT * FROM users WHERE uid=?', (uid,)).fetchone()
            if apply and not (row and row['scope']):
                if not row or row['changed'] <= now-86400:
                    name = apply[1] or '未署名'
                    if not name.isprintable():
                        return account.reply(msg, '请使用普通文字填写姓名。')
                    db.execute("DELETE FROM users WHERE scope='' AND changed<=?", (now-86400,))
                    if db.execute("SELECT count(*) FROM users WHERE scope=''").fetchone()[0] >= 200:
                        return account.reply(msg, '待审核人数已满，请联系管理员。')
                    code = str(secrets.randbelow(90000000)+10000000)
                    db.execute("INSERT INTO users VALUES (?,?,?,?,'','',?,?)",
                               (app, uid, name, code, now, secrets.token_hex(16)))
                    self.log(db, app, name+' #'+uid[:6], '申请授权')
                else:
                    code = row['code']
                answer = '申请编号 ' + code + '，自申请起 24 小时有效。请当面向管理员出示此编号。'
            elif not row or not row['scope']:
                answer = '尚未授权。请发送「申请授权 姓名」，再联系管理员核对编号。'
            else:
                answer, detail = self.command(row, match, confirm, text)
                if detail:
                    self.log(db, app, row['name']+' #'+uid[:6], detail)
        return account.reply(msg, answer)

    def command(self, row, match, confirm, text):
        p, uid, scope = self.panel, row['uid'], row['scope']
        rights = row['rights'].split(',')
        if text == '取消':
            self.pending.pop(uid, None)
            return '已取消待确认操作。', '取消待确认操作'
        if confirm:
            item = self.pending.pop(uid, None)
            if not item or item['expiry'] < time.monotonic() or item['code'] != confirm[1]:
                return '确认无效或已超时，请重新发送指令。', '确认失败'
            action, target = item['action'], item['target']
        elif match:
            action = ACTIONS[match[1] or match[4]]
            target = (match[2] or match[3]).strip()
            if action == 'status' and target == '电脑':
                target = '全部'
        else:
            return self.scope_name(scope)+' · '+'、'.join(RIGHTS[r] for r in rights)+'\n发送「机房帮助」查看用法。', ''
        if action not in rights:
            return '没有此操作权限。', '拒绝 · '+RIGHTS[action]
        p.last_view = p.now()
        rows = p.group_devices(scope) if scope in GROUPS else {scope: p.devices.get(scope)}
        allowed = [d for d in rows.values() if d and not d['disabled']]
        bulk = target == '全部' or (scope in GROUPS and target == GROUPS[scope])
        if not bulk:
            allowed = [d for d in allowed if d['name'].casefold() == target.casefold()]
        if not allowed or (not bulk and len(allowed) != 1):
            return '请核对授权范围和电脑名称。', '目标不在可用范围'
        title = self.scope_name(scope) if bulk else allowed[0]['name']
        desc = RIGHTS[action]+' · '+title
        if action == 'status':
            online = [d for d in allowed if p.online(d)]
            result = f'{title} · 在线 {len(online)}/{len(allowed)}，客户端在线 {sum(p.managed(d) for d in allowed)} 台'
            if len(allowed) == 1 and allowed[0]['note']:
                result += '\n' + allowed[0]['note']
            if p.now()-p.checked_at >= 25:
                result += '\n正在刷新网络状态，约 10 秒后可再查。'
            return result, desc
        eligible = p.power_targets(action, allowed)
        targets = sorted((d['id'], d['name']) for d in eligible)
        if not targets:
            return '当前没有可执行的电脑，请检查在线状态、客户端和任务。', desc+' · 无可执行目标'
        if confirm:
            if targets != item['targets'] or row['revision'] != item['revision']:
                return '可操作的电脑或授权已变化，请重新发送指令。', desc+' · 清单变更，已取消'
        elif action != 'wake' or bulk:
            code = str(secrets.randbelow(900000)+100000)
            self.pending[uid] = dict(code=code, expiry=time.monotonic()+60, action=action,
                                     target=target, targets=targets, revision=row['revision'])
            preview = '、'.join(name for _, name in targets[:8]) + ('等' if len(targets)>8 else '')
            return (f'{desc}，共 {len(targets)} 台（{preview}）。\n请在 60 秒内回复「确认 {code}」，'
                    '或回复「取消」。'), desc+' · 待确认'
        self.pending.pop(uid, None)
        count = p.queue_power(action, eligible, 'wechat-'+uid[:8])
        result = f'{desc} · 已提交 {count}/{len(targets)} 台'
        return result+'。实际结果请稍后查询状态。', result
