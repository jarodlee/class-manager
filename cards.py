"""One visible, cancellable desktop request per device. Call under panel.lock except receive()."""
import base64
import hashlib
import io
import ipaddress
import logging
from collections import deque
import os
import re
import secrets
import tempfile
from datetime import datetime, timedelta, timezone

from flask import abort, jsonify, request
from PIL import Image, ImageDraw, ImageFont

log = logging.getLogger(__name__)
log.setLevel(logging.INFO)
if not log.hasHandlers():
    log.addHandler(logging.StreamHandler())
    log.propagate = False

ZONE = timezone(timedelta(hours=8))
OPERATIONS = ('shot', 'thumbnail', 'picture', 'shotPlan', 'shotGroup')


def stamp(timestamp):
    return datetime.fromtimestamp(timestamp, ZONE).strftime('%Y-%m-%d %H:%M:%S')


def device_caption(d, data):
    # Direct connections have a server-verified address. Behind NAT the peer is a router.
    address = d['ip']
    if d.get('routed'):
        address = '路由出口 ' + address
        reported = data.get('localIP')
        if isinstance(reported, str) and len(reported) <= 15:
            try:
                local = ipaddress.IPv4Address(reported)
            except ValueError:
                pass
            else:
                if (local.is_private and not local.is_loopback and not local.is_link_local
                        and not local.is_unspecified and not local.is_reserved):
                    address = str(local)
    return d['name'] + ' · ' + address


def add_marks(image, operator, timestamp, device):
    """Burn all three labels into the saved JPEG and its thumbnail."""
    size = min(24, max(14, image.width // 50))
    for face in ('wqy-microhei.ttc', 'NotoSansCJK-Regular.ttc', 'wqy-zenhei.ttc'):
        try:
            font = ImageFont.truetype(face, size=size)
            break
        except OSError:
            continue
    else:
        font = ImageFont.load_default(size=size)

    def label(text, max_width):
        left, top, right, base = font.getbbox(text)
        mark = Image.new('RGB', (right-left+16, base-top+12), '#101d2c')
        ImageDraw.Draw(mark).text((8-left, 6-top), text, font=font, fill='white')
        mark.thumbnail((max_width, image.height//3))
        return mark

    clock = label(stamp(timestamp), image.width//2)
    clock_x = image.width - clock.width
    image.paste(clock, (clock_x, 0))
    image.paste(label(operator, clock_x - 8), (0, 0))
    caption = label(device, image.width * 9 // 10)
    image.paste(caption, (0, image.height-caption.height))


def thumbnail(image):
    image.thumbnail((420, 300))
    with io.BytesIO() as buf:
        image.save(buf, 'JPEG', quality=80)
        return buf.getvalue()


class Cards:
    def __init__(self, panel):
        self.p = panel
        self.folder = panel.enrollment.with_name('screens')
        self.folder.mkdir(mode=0o700, exist_ok=True)
        self.pending = {}
        self.plans = {}
        self.dispatched = deque()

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
        task = self.pending.pop(d['id'], None)
        if task:
            device = hashlib.sha256(d['id'].encode()).hexdigest()[:10]
            sent = task.get('sent_at')
            received = task.get('received_at')
            log.info('snapshot device=%s group=%s result=%s elapsed=%.2fs dispatch_ms=%s upload_ms=%s bytes=%d',
                     device, task['group'], text, self.p.now()-task['created'],
                     round(1000*(sent-task['created'])) if sent is not None else '-',
                     round(1000*(received-sent)) if received is not None and sent is not None else '-',
                     task.get('size', 0))
            d['shot_status'] = text

    def revoke(self, actor):
        self.plans.pop(actor, None)
        for key, task in list(self.pending.items()):
            if task['actor'] == actor:
                self.finish(self.p.devices[key], '权限已变更')

    def job(self, d):
        task = self.pending.get(d['id'])
        if task and (task['expires'] <= self.p.now() or not self.p.managed(d)):
            reason = '截图上传超时' if task['sent'] else '桌面响应超时'
            self.finish(d, reason if self.p.managed(d) else '客户端已断开')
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
            status = ('正在保存截图' if task.get('saving') else '等待截图上传' if task['sent']
                      else '截图排队中' if task.get('queued') else '等待桌面响应')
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

    def enqueue(self, d, actor, operator, group=False):
        now = self.p.now()
        self.pending[d['id']] = dict(actor=actor, operator=operator, id=secrets.token_hex(16),
                                     sent=False, group=group, created=now, expires=now+40)
        d['shot_after'] = now+20

    def group_command(self, db, devices, data, op, actor, name, app, operator):
        p = self.p
        group, network = data.get('group'), data.get('network')
        if group not in ('students', 'teachers', 'ungrouped', 'all'):
            abort(400)
        title = '所有电脑' if group == 'all' else p.labels[group]
        if network is not None:
            allowed = ['', 'screens'] + [ip.rsplit('.', 1)[1] for ip in p.teacher_networks()]
            if group != 'teachers' or network not in allowed:
                abort(400)
            alias = p.wechat.router_names(db).get(network)
            title += ' · ' + ('智慧屏' if network == 'screens' else '路由器 ' + network if network else '直连电脑')
            if alias:
                title += ' · ' + alias
        eligible = []
        total = 0
        for d in devices.values():
            if d['disabled'] or (group != 'all' and p.membership(d) != group):
                continue
            if network is not None:
                router = p.newcomers[d['id']]['ip'].rsplit('.', 1)[1] if d.get('routed') else ''
                section = 'screens' if p.screen_building(d) else router
                if section != network:
                    continue
            total += 1
            p.refresh(d)
            if self.metadata(d, True)['shot']['enabled']:
                eligible.append(d)
        # A short-lived, actor-bound preview avoids sending long lists over the mobile API.
        roster = sorted((d['id'], d['name'], d['proof']) for d in eligible)
        if op == 'shotPlan':
            self.plans.pop(actor, None)
            ticket = secrets.token_hex(16) if eligible else ''
            if ticket:
                self.plans[actor] = dict(ticket=ticket, until=p.now()+60, group=group,
                                         network=network, roster=roster, title=title)
            return jsonify(title=title, total=total, ticket=ticket, names=[d['name'] for d in eligible])
        plan = self.plans.pop(actor, None)
        if (not plan or plan['until'] <= p.now() or plan['ticket'] != data.get('ticket')
                or plan['group'] != group or plan['network'] != network
                or plan['title'] != title or plan['roster'] != roster):
            abort(409)
        p.wechat.log(db, app, name, f"全体截图 · {title} · 提交 {len(eligible)}/{total} 台")
        for d in eligible:
            self.enqueue(d, actor, operator, group=True)
        return jsonify(count=len(eligible))

    def command(self, db, devices, data, op, actor, name, app, *, operator):
        if op in ('shotPlan', 'shotGroup'):
            return self.group_command(db, devices, data, op, actor, name, app, operator)
        key = data.get('key')
        d = devices.get(key) if isinstance(key, str) else None
        if not d or d['disabled']:
            abort(404)
        p = self.p
        if op == 'shot':
            if not self.metadata(d, True)['shot']['enabled']:
                abort(409)
            p.wechat.log(db, app, name, '请求单次截图 · ' + d['name'])
            self.enqueue(d, actor, operator)
            return jsonify(ok=True)
        path = self.path(d)
        if not path.is_file():
            abort(404)
        revision = str(path.stat().st_mtime_ns)
        if op == 'picture':
            p.wechat.log(db, app, name, '查看截图 · ' + d['name'])
            payload = path.read_bytes()
        else:
            cached, payload = d.get('shot_thumb', (None, None))
            if cached != revision:
                with Image.open(path) as im:
                    payload = thumbnail(im)
                d['shot_thumb'] = (revision, payload)
        return jsonify(jpeg=base64.b64encode(payload).decode(), revision=revision)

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
        now = self.p.now()
        if task['group']:
            # Pace actual handoffs, not enqueue times. Polls may all arrive on the same beat.
            while self.dispatched and self.dispatched[0] <= now-1:
                self.dispatched.popleft()
            if len(self.dispatched) >= 4:
                task['queued'] = True
                return jsonify(mac=mac, wait=500+secrets.randbelow(500))
            self.dispatched.append(now)
        task.update(sent=True, sent_at=now, expires=now+35)
        return jsonify(id=task['id'], kind='snapshot', wait=1000, mac=mac)

    def receive(self, d, data):
        digest = hashlib.sha256(request.get_data()).digest()
        with self.p.lock:
            self.authenticate(d, data)
            # An acknowledgement may be lost. Accept only a byte-identical retry, without rewriting.
            receipt, until = d.get('shot_receipt', (None, 0))
            if until > self.p.now() and receipt == digest:
                return jsonify(ok=True)
            task = self.job(d)
            if not task or not task['sent'] or task['id'] != data.get('id'):
                abort(409)
            if task.get('saving'):
                abort(503)
            task.update(received_at=self.p.now(), size=request.content_length or 0)
            result = data.get('result')
            if result != 'ok':
                self.finish(d, '已取消' if result == 'cancelled' else '桌面不可用')
                return jsonify(ok=True)
            caption = device_caption(d, data)
            task['saving'] = True

        # Do not block heartbeats or other uploads while decoding, stamping or syncing.
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(dir=self.folder, delete=False) as tmp:
                preview = self.prepare(tmp, data.get('jpeg'), task['operator'], caption)
            revision = str(os.stat(tmp.name).st_mtime_ns)
            with self.p.lock:
                if self.job(d) is not task or d['disabled']:
                    abort(409)
                self.authenticate(d, data)
                os.replace(tmp.name, self.path(d))
                d['shot_thumb'] = (revision, preview)
                d['shot_receipt'] = (digest, self.p.now()+35)
                self.finish(d, '已更新')
            return jsonify(ok=True)
        except (ValueError, OSError, SyntaxError, Image.DecompressionBombError):
            abort(400)
        finally:
            with self.p.lock:
                if self.pending.get(d['id']) is task:
                    self.finish(d, '截图未保存')
            if tmp is not None:
                try:
                    os.unlink(tmp.name)
                except FileNotFoundError:
                    pass

    def prepare(self, tmp, encoded, operator, caption):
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
        add_marks(image, operator, now, caption)
        image.save(tmp, 'JPEG', quality=88)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.utime(tmp.name, (now, now))
        return thumbnail(image)
