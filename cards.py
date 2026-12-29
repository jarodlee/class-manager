"""One visible, cancellable desktop request per device. Call under panel.lock."""
import base64
import hashlib
import io
import os
import re
import secrets
import tempfile
from datetime import datetime, timedelta, timezone

from flask import abort, jsonify, request
from PIL import Image, ImageDraw, ImageFont

ZONE = timezone(timedelta(hours=8))
OPERATIONS = ('shot', 'thumbnail', 'picture')


def stamp(timestamp):
    return datetime.fromtimestamp(timestamp, ZONE).strftime('%Y-%m-%d %H:%M:%S')


class Cards:
    def __init__(self, panel):
        self.p = panel
        self.folder = panel.enrollment.with_name('screens')
        self.folder.mkdir(mode=0o700, exist_ok=True)
        self.pending = {}

    def heartbeat(self, d, data):
        rates = data.get('rates')
        valid = isinstance(rates, list) and len(rates) == 2 and all(
            type(n) is int and 0 <= n <= 0xffffffff for n in rates)
        token = request.headers.get('X-ClassPower-Identity', '')
        proof = hashlib.sha256(('desktop:' + token).encode()).hexdigest() if re.fullmatch('[a-f0-9]{64}', token) else ''
        if d.get('proof') != proof or data['uptime'] < d['uptime'] or not self.p.managed(d):
            self.finish(d, '连接已变更')
        d.update(rates=rates if valid else None, proof=proof)

    def path(self, d):
        return self.folder / (hashlib.sha256(d['id'].encode()).hexdigest() + '.jpg')

    def finish(self, d, text):
        if self.pending.pop(d['id'], None):
            d['shot_status'] = text

    def revoke(self, actor):
        for key, task in list(self.pending.items()):
            if task['actor'] == actor:
                self.finish(self.p.devices[key], '权限已变更')

    def job(self, d):
        task = self.pending.get(d['id'])
        if task and (task['expires'] <= self.p.now() or not self.p.managed(d)):
            self.finish(d, '截图超时')
            return None
        return task

    def waiting(self, d):
        task = self.job(d)
        return task and not task['sent']

    def metadata(self, d, admin):
        p = self.p
        row = dict(rates=d.get('rates') if p.managed(d) else None)
        if not admin or d['disabled']:
            return row
        try:
            stat = self.path(d).stat()
            shot = dict(revision=str(stat.st_mtime_ns), time=stamp(stat.st_mtime))
        except FileNotFoundError:
            shot = {}
        task = self.job(d)
        enabled = False
        if task:
            status = '等待电脑响应' if not task['sent'] else '等待截图结果'
        elif not p.managed(d):
            status = '客户端离线'
        elif p.rollout.number(p.rollout.record(d).get('version')) < (1, 5, 0):
            status = '需升级至 1.5.0'
        elif not d.get('proof'):
            status = '未验证身份'
        elif d['job'] or p.rollout.busy(d):
            status = '设备忙'
        else:
            enabled = p.now() >= d.get('shot_after', 0)
            status = d.get('shot_status', '电脑端可取消')
        row['shot'] = dict(shot, enabled=enabled, status=status)
        return row

    def command(self, db, devices, data, op, actor, name, app):
        key = data.get('key')
        d = devices.get(key) if isinstance(key, str) else None
        if not d or d['disabled']:
            abort(404)
        p = self.p
        if op == 'shot':
            if not self.metadata(d, True)['shot']['enabled']:
                abort(409)
            p.wechat.log(db, app, name, '请求单次截图 · ' + d['name'])
            self.pending[d['id']] = dict(actor=actor, id=secrets.token_hex(16), sent=False, expires=p.now()+20)
            d['shot_after'] = p.now()+20
            return jsonify(ok=True)
        path = self.path(d)
        if not path.is_file():
            abort(404)
        if op == 'picture':
            p.wechat.log(db, app, name, '查看截图 · ' + d['name'])
            payload = path.read_bytes()
        else:
            with Image.open(path) as im, io.BytesIO() as buf:
                im.thumbnail((420, 300))
                im.save(buf, 'JPEG', quality=80)
                payload = buf.getvalue()
        return jsonify(jpeg=base64.b64encode(payload).decode(), revision=str(path.stat().st_mtime_ns))

    def authenticate(self, d, data):
        proof = request.headers.get('X-ClassPower-Identity', '')
        if (not d.get('proof') or not re.fullmatch('[0-9a-f]{64}', proof)
                or not secrets.compare_digest(proof, d['proof'])
                or self.p.rollout.number(data.get('version')) < (1, 5, 0)
                or request.remote_addr != d['ip']):
            abort(403)

    def dispatch(self, d, data, mac):
        self.authenticate(d, data)
        task = self.pending[d['id']]
        task.update(sent=True, expires=self.p.now()+16)
        return jsonify(id=task['id'], kind='snapshot', wait=1000, mac=mac)

    def receive(self, d, data):
        self.authenticate(d, data)
        task = self.job(d)
        if not task or not task['sent'] or task['id'] != data.get('id'):
            abort(409)
        result = data.get('result')
        if result != 'ok':
            self.finish(d, '已取消' if result == 'cancelled' else '桌面不可用')
            return jsonify(ok=True)
        self.finish(d, '截图未保存')
        try:
            self.store(self.path(d), data.get('jpeg'))
        except (ValueError, OSError, SyntaxError, Image.DecompressionBombError):
            abort(400)
        d['shot_status'] = '已更新'
        return jsonify(ok=True)

    def store(self, path, encoded):
        if not isinstance(encoded, str):
            raise ValueError()
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) > 700*1024:
            raise ValueError()
        with Image.open(io.BytesIO(raw), formats=['JPEG']) as im:
            if min(im.size) < 64 or max(im.size) > 1280:
                raise ValueError()
            image = im.convert('RGB')
        image.info.clear()
        # Stamp the server receipt time onto the sanitized image itself.
        now = datetime.now(ZONE).timestamp()
        font = ImageFont.load_default(size=min(20, max(5, image.width//13)))
        draw = ImageDraw.Draw(image)
        label = stamp(now)
        box = draw.textbbox((4, 2), label, font=font)
        draw.rectangle((0, 0, box[2]+5, box[3]+4), fill='black')
        draw.text((4, 2), label, font=font, fill='white')
        with tempfile.NamedTemporaryFile(dir=self.folder, delete=False) as tmp:
            try:
                image.save(tmp, 'JPEG', quality=88)
                tmp.flush()
                os.fsync(tmp.fileno())
                os.utime(tmp.name, (now, now))
                os.replace(tmp.name, path)
            finally:
                if os.path.exists(tmp.name):
                    os.unlink(tmp.name)
