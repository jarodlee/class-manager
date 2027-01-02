"""Session-only classroom controls. All entry points hold the panel lock."""
import hashlib
import json
import re
import secrets
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from flask import abort, jsonify

MINIMUM = (1, 4, 0)
DEFAULTS = {'chrome': 'Chrome', 'paint': '画图 Paint', 'typing': '金山打字通'}
ARROWS = {'left':'左', 'right':'右', 'up':'上', 'down':'下'}
LEVELS = {'mute':'静音', '50':'50%', '100':'最大音量'}
RESULTS = {'ok':'已执行', 'missing':'未找到软件，请检查安装路径', 'denied':'路径不允许',
           'input':'窗口未接收按键', 'audio':'音量设置失败，请检查播放设备', 'launch':'启动失败'}
BLOCKED = set('powershell pwsh cmd rundll32 regsvr32 mshta wscript cscript msiexec reg schtasks '
              'shutdown python pythonw node bash wsl conhost explorer'.split())


def timestamp(offset=0):
    moment = datetime.now(timezone(timedelta(hours=8))) + timedelta(seconds=offset)
    return moment.strftime('%Y-%m-%d %H:%M:%S')


def valid_path(path):
    if not isinstance(path, str) or not path.isprintable() or len(path.encode('utf-8')) > 720:
        return False
    if not re.fullmatch(r'[a-zA-Z]:\\[^/:"<>|?*%]+', path):
        return False
    parts = path.lower()[3:].split('\\')
    if len(parts) < 2 or any(not s or s.strip()!=s or s.endswith('.') for s in parts):
        return False
    if set(parts) & {'windows','users','temp','tmp','downloads','recycler','$recycle.bin','programdata','classpower'}:
        return False
    return len(parts[-1]) > 4 and parts[-1].endswith('.exe') and parts[-1][:-4] not in BLOCKED


class Software:
    def __init__(self, bridge):
        self.bridge = bridge
        self.p = bridge.panel
        self.file = self.p.enrollment.with_name('programs.json')
        self.catalog = {i:dict(name=name,path='') for i,name in DEFAULTS.items()}
        if self.file.exists():
            self.catalog.update(json.loads(self.file.read_text()))
        self.until = {}
        self.live, self.focus, self.retry = {}, {}, {}
        self.batch_focus = {}
        self.queues = defaultdict(list)
        self.last = {}
        self.batches = {}

    def supported(self, d):
        r = self.p.rollout
        return r.number(r.record(d).get('version')) >= MINIMUM

    def ready(self, d):
        p = self.p
        return (not d['disabled'] and p.managed(d) and self.supported(d)
                and not d['job'] and not p.rollout.busy(d))

    def awake(self, key):
        return self.live.get(key, -10) > self.p.now()-6

    def heartbeat(self, d):
        # Store wall time at ingress. Liveness checks continue to use the monotonic clock.
        d['beatAt'] = timestamp()

    def desktop_seen(self, d, now):
        self.live[d['id']] = now
        d['desktopAt'] = timestamp()

    def desktop_request(self, d, mac):
        """Reuse the existing interactive task. Never execute software in the boot service."""
        p, key = self.p, d['id']
        if self.awake(key):
            return {}
        wall = p.walls.command(d,mac)
        if wall:
            return wall
        if (self.until.get(key,0) > p.now() or p.cards.waiting(d)) and self.ready(d) and self.retry.get(key,0) <= p.now():
            self.retry[key] = p.now()+12
            return dict(action='desktop', id=secrets.token_hex(16), mac=mac)
        return {}

    def finish(self, key, job, result, *, expired=False):
        job['result'] = result
        # A late acknowledgement must not replace a newer command on the same device.
        if self.last.get(key) is job:
            job['at'] = timestamp(job['expires']-self.p.now()) if expired else timestamp()
            job['phase'] = '到期' if expired else '取消' if '取消' in result else '回执'

    def expire(self, key):
        q = self.queues[key]
        for job in q[:]:
            if job['expires'] <= self.p.now():
                self.finish(key, job, '结果未确认' if job['sent'] else '已过期，未执行', expired=True)
                q.remove(job)

    def revoke(self, actor):
        self.p.cards.revoke(actor)
        self.batches.pop(actor,None)
        for key,q in self.queues.items():
            for job in q[:]:
                if job['actor']==actor and not job['sent']:
                    self.finish(key,job,'权限已变，取消')
                    q.remove(job)

    def poll(self, d, data, mac):
        p, key = self.p, d['id']
        if p.rollout.number(data.get('version')) < MINIMUM:
            abort(403)
        q = self.queues[key]
        if q and q[0]['sent'] and data.get('ack') == q[0]['id']:
            job = q.pop(0)
            self.finish(key, job, RESULTS.get(str(data.get('result')), '执行失败'))
        self.expire(key)
        now = p.now()
        # Revocation is handled under the same lock. Check moves and expiry
        # again before the desktop can collect a queued command.
        for job in q[:]:
            if not job['sent'] and (job['valid_until'] <= time.time() or
                    (job['group'] and p.membership(d) != job['group'])):
                self.finish(key,job,'权限已变，取消')
                q.remove(job)
        if self.ready(d) and not q and p.cards.waiting(d):
            reply = p.cards.dispatch(d,data,mac)
            self.desktop_seen(d, now)
            return reply
        if not self.ready(d) or (self.until.get(key,0) <= now and not q):
            self.live.pop(key,None)
            for job in q:
                self.finish(key,job,'已取消')
            q.clear()
            return '',204
        self.desktop_seen(d, now)
        # The idle interval stays below the two-second key expiry even on the first press.
        wait = 160 if self.focus.get(key,0)>now or q else 500 if self.batch_focus.get(key,0)>now else 1400
        reply = dict(mac=mac,wait=wait)
        if q and not q[0]['sent']:
            job = q[0]
            job['sent'] = True
            job['expires'] = now+10
            job.update(phase='下发', at=timestamp())
            reply.update(id=job['id'],kind=job['kind'],value=job['value'],path=job['path'])
        elif not q:
            reply['wall'] = bool(p.walls.command(d,mac))
        return jsonify(reply)

    def configure(self, data):
        info = dict(self.catalog)
        key, name, path = (data.get(k,'') for k in ('app','name','path'))
        if not all(isinstance(v,str) for v in (key,name,path)):
            abort(400)
        if key and key not in info:
            abort(409)
        if data.get('remove') is True:
            if key not in info:
                abort(400)
            if key in DEFAULTS:
                info[key] = dict(name=DEFAULTS[key],path='')
            else:
                del info[key]
            label = '恢复默认或移除软件'
        else:
            if not (name.isprintable() and 1<=len(name.strip())<=30 and valid_path(path)):
                abort(400)
            if not key and len(info)>=32:
                abort(409)
            if any(k!=key and item['name'].casefold()==name.strip().casefold() for k,item in info.items()):
                abort(409)
            info[key or secrets.token_hex(8)] = dict(name=name.strip(),path=path)
            label = '配置软件 · '+name.strip()
        tmp = self.file.with_suffix('.new')
        tmp.write_text(json.dumps(info,ensure_ascii=False))
        tmp.replace(self.file)
        self.catalog = info
        return label

    def update_devices(self, group):
        # Only software updates have this extra scope. Power and wallpaper keep their group boundaries.
        return self.p.devices if group=='all' else self.p.group_devices(group)

    def update_plan(self, actor, group):
        p = self.p
        devices = self.update_devices(group)
        eligible = p.rollout.candidates(devices)
        progress = dict(current=0, queued=0, offline=0, active=0, failed=0, other=0)
        for d in devices.values():
            if d['disabled']:
                continue
            r = p.rollout.record(d)
            if p.rollout.number(r.get('version')) >= p.rollout.number(p.rollout.version):
                stage = 'current'
            elif r.get('ticket'):
                stage = 'active'
            elif r.get('target') in p.rollout.packages and r.get('status')=='等待接入':
                stage = 'queued' if p.managed(d) else 'offline'
            else:
                stage = 'failed' if r.get('target') in p.rollout.packages else 'other'
            progress[stage] += 1
        roster = sorted((key, d['name'], p.rollout.record(d).get('version', ''))
                        for key, d in eligible.items())
        snapshot = json.dumps([actor, group, p.rollout.release['sha256'], roster])
        return dict(progress=progress, count=len(roster), unknown=sum(not version for _, _, version in roster),
                    token=hashlib.sha256(snapshot.encode()).hexdigest())

    def handle(self, db, actor, who, app, data, *, can_publish=False, allowed=None,
               scope='all', valid_until=float('inf')):
        if not isinstance(data,dict):
            abort(400)
        p, now = self.p, self.p.now()
        action = data.get('command')
        can_configure = allowed is None or can_publish
        if not can_configure and action not in ('state','launch','key','volume'):
            abort(403)
        roster = p.devices if allowed is None else allowed
        group_limit = scope if scope in ('students','teachers','ungrouped') else None
        digest = hashlib.sha256(json.dumps(self.catalog,sort_keys=True).encode()).hexdigest()[:20]
        if action=='publish':
            if not can_publish:
                abort(403)
            group = data.get('group')
            plan = self.update_plan(actor, group)
            if data.get('version')!=p.rollout.version or data.get('token')!=plan['token']:
                abort(409)
            if not plan['count']:
                return jsonify(count=0)
            count = p.rollout.publish(self.update_devices(group))
            scope = '所有电脑' if group=='all' else p.labels[group]
            self.bridge.log(db, app, who, f"下发更新 · {scope} · {p.rollout.version} · {count} 台")
            return jsonify(count=count)
        if action=='configure':
            if data.get('revision')!=digest:
                abort(409)
            detail = self.configure(data)
            self.bridge.log(db,app,who,detail)
            return jsonify(ok=True)
        devices = {hashlib.sha256((actor+d['id']).encode()).hexdigest()[:20]:d
                   for d in roster.values() if d and not d['disabled']}
        if action=='state':
            rows = []
            for k,d in devices.items():
                key = d['id']
                self.until[key] = now+45
                self.expire(key)
                ready = self.ready(d)
                if ready and k==data.get('focus'):
                    self.focus[key] = now+6
                connected = ready and self.awake(key)
                status = ('桌面在线' if connected else '客户端离线' if not p.managed(d)
                          else '需更新至 1.4.0' if not self.supported(d) else '正在连接桌面' if ready else '忙碌')
                last = self.last.get(key)
                if last and not can_configure and last['actor']!=actor:
                    last = None
                note = ''
                if last:
                    result = last['result'] or ('等待回执' if last['sent'] else '等待接收')
                    note = last['label']+' · '+result
                rows.append(dict(key=k,name=d['name'],group=p.membership(d),ready=ready,
                                 connected=connected,status=status,
                                 statusAt=d.get('desktopAt' if connected else 'beatAt', ''),
                                 statusSource='桌面通信' if connected else '末次心跳',
                                 note=note,noteAt=last['at'] if last else '',
                                 noteSource=last['phase'] if last else '',
                                 update=p.rollout.status(d,p.managed(d)) if can_publish else ''))
            batch = [j for j in self.batches.get(actor,[]) if j['key'] in devices]
            results = [j['result'] for j in batch]
            updates = None
            if can_publish:
                updates = dict(version=p.rollout.version, automatic=p.rollout.AUTO_PUBLISH, limit=p.rollout.MAX_DOWNLOADS, groups={
                    g:self.update_plan(actor, g) for g in ('all','students','teachers','ungrouped')})
            apps = [dict(id=k,builtin=k in DEFAULTS,**v) if can_configure else dict(id=k,name=v['name'])
                    for k,v in self.catalog.items()]
            return jsonify(rows=rows,updates=updates,revision=digest,apps=apps,scope=scope,
                       canConfigure=can_configure,total=len(results),done=results.count('已执行'),
                       pending=results.count(''),failed=[j['device']+' · '+j['result'] for j in batch
                       if j['result'] and j['result']!='已执行'])
        kind, value, target = action, data.get('value'), data.get('target')
        if not isinstance(value,str) or not isinstance(target,str):
            abort(400)
        path = ''
        if kind=='launch' and value in self.catalog:
            if data.get('revision')!=digest:
                abort(409)
            label = '打开 '+self.catalog[value]['name']
            path = self.catalog[value]['path']
            if path and not valid_path(path):
                abort(400)
        elif kind=='key' and value in ARROWS:
            label = '方向键 '+ARROWS[value]
        elif kind=='volume' and value in LEVELS:
            label = '音量 '+LEVELS[value]
        else:
            abort(400)
        requested = data.get('targets')
        if target in devices:
            if requested is not None:
                abort(400)
            targets = [(target,devices[target])]
        elif target=='custom':
            if scope=='single':
                abort(403)
            if not isinstance(requested,list) or not requested or not all(isinstance(k,str) for k in requested):
                abort(400)
            if len(set(requested))!=len(requested) or any(k not in devices for k in requested):
                abort(409)
            targets = [(k,devices[k]) for k in requested]
        elif target in ('all','students','teachers','ungrouped'):
            if scope!='all' and target!=scope:
                abort(403)
            targets = [(k,d) for k,d in devices.items() if target=='all' or p.membership(d)==target]
        else:
            abort(403 if allowed is not None else 400)
        selected = [(k,d) for k,d in targets if self.ready(d) and (kind!='key' or self.awake(d['id']))]
        if target not in devices and requested != sorted(k for k,d in selected):
            abort(409)
        if not selected:
            abort(409)
        for _,d in selected:
            self.expire(d['id'])
            if len(self.queues[d['id']])>=12:
                abort(429)
        batch = []
        for opaque,d in selected:
            key = d['id']
            self.until[key] = now+45
            job = dict(actor=actor,key=opaque,group=group_limit,valid_until=valid_until,
                       device=d['name'],id=secrets.token_hex(16),kind=kind,
                       value=value,path=path,label=label,sent=False,result='',
                       expires=now+(2 if kind=='key' else 22))
            self.queues[key].append(job)
            job.update(phase='提交', at=timestamp())
            self.last[key] = job
            batch.append(job)
            if target in devices:
                self.focus[key] = now+6
            elif kind=='key':
                self.batch_focus[key] = now+6
        self.batches[actor] = batch
        if target in devices:
            scope = selected[0][1]['name']
        elif target=='custom':
            scope = '自选 · '+'、'.join(d['name'] for _,d in selected)
        else:
            scope = '所有电脑' if target=='all' else p.labels[target]
        detail = f'{label} · {scope} · {len(selected)} 台'
        self.bridge.log(db,app,who,detail)
        return jsonify(count=len(selected))
