"""Session-only classroom controls. All entry points hold the panel lock."""
import hashlib
import json
import re
import secrets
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


def timestamp():
    return datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S')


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
        self.until = 0
        self.live, self.focus, self.retry = {}, {}, {}
        self.batch_focus = {}
        self.queues = defaultdict(list)
        self.last = {}
        self.observed = {}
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

    def desktop_request(self, d, mac):
        """Reuse the existing interactive task. Never execute software in the boot service."""
        p, key = self.p, d['id']
        if self.awake(key):
            return {}
        wall = p.walls.command(d,mac)
        if wall:
            return wall
        if (self.until > p.now() or p.cards.waiting(d)) and self.ready(d) and self.retry.get(key,0) <= p.now():
            self.retry[key] = p.now()+12
            return dict(action='desktop', id=secrets.token_hex(16), mac=mac)
        return {}

    def finish(self, key, job, result):
        job['result'] = result
        self.last[key] = (job['label']+' · '+result, timestamp())

    def expire(self, key):
        q = self.queues[key]
        for job in q[:]:
            if job['expires'] <= self.p.now():
                self.finish(key, job, '结果未确认' if job['sent'] else '已过期，未执行')
                q.remove(job)

    def revoke(self, actor):
        self.p.cards.revoke(actor)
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
        if self.ready(d) and not q and p.cards.waiting(d):
            reply = p.cards.dispatch(d,data,mac)
            self.live[key] = now
            return reply
        if not self.ready(d) or (self.until <= now and not q):
            self.live.pop(key,None)
            for job in q:
                self.finish(key,job,'已取消')
            q.clear()
            return '',204
        self.live[key] = now
        # The idle interval stays below the two-second key expiry even on the first press.
        wait = 160 if self.focus.get(key,0)>now or q else 500 if self.batch_focus.get(key,0)>now else 1400
        reply = dict(mac=mac,wait=wait)
        if q and not q[0]['sent']:
            job = q[0]
            job['sent'] = True
            job['expires'] = now+10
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
        eligible = p.rollout.candidates(self.update_devices(group))
        roster = sorted((key, d['name'], p.rollout.record(d).get('version', ''))
                        for key, d in eligible.items())
        snapshot = json.dumps([actor, group, p.rollout.release['sha256'], roster])
        return dict(count=len(roster), unknown=sum(not version for _, _, version in roster),
                    token=hashlib.sha256(snapshot.encode()).hexdigest())

    def handle(self, db, actor, who, app, data, *, can_publish=False):
        if not isinstance(data,dict):
            abort(400)
        p, now = self.p, self.p.now()
        action = data.get('command')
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
                   for d in p.devices.values() if not d['disabled']}
        if action=='state':
            self.until = now+45
            rows = []
            for k,d in devices.items():
                key = d['id']
                self.expire(key)
                ready = self.ready(d)
                if ready and k==data.get('focus'):
                    self.focus[key] = now+6
                connected = ready and self.awake(key)
                status = ('桌面在线' if connected else '客户端离线' if not p.managed(d)
                          else '需更新至 1.4.0' if not self.supported(d) else '正在连接桌面' if ready else '忙碌')
                # First observation of this state, not a claim about when the PC powered on.
                if key not in self.observed or self.observed[key][0] != status:
                    self.observed[key] = (status, timestamp())
                note, note_at = self.last.get(key, ('', ''))
                rows.append(dict(key=k,name=d['name'],group=p.membership(d),ready=ready,
                                 connected=connected,status=status,statusAt=self.observed[key][1],
                                 note=note,noteAt=note_at))
            batch = self.batches.get(actor,[])
            results = [j['result'] for j in batch]
            updates = None
            if can_publish:
                updates = dict(version=p.rollout.version, groups={
                    g:self.update_plan(actor, g) for g in ('all','students','teachers','ungrouped')})
            return jsonify(rows=rows,updates=updates,revision=digest,apps=[dict(id=k,builtin=k in DEFAULTS,**v)
                       for k,v in self.catalog.items()],total=len(results),done=results.count('已执行'),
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
            targets = [(target,devices[target])]
        elif target=='custom':
            if not isinstance(requested,list) or not requested or not all(isinstance(k,str) for k in requested):
                abort(400)
            if len(set(requested))!=len(requested) or any(k not in devices for k in requested):
                abort(409)
            targets = [(k,devices[k]) for k in requested]
        elif target in ('all','students','teachers','ungrouped'):
            targets = [(k,d) for k,d in devices.items() if target=='all' or p.membership(d)==target]
        else:
            abort(400)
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
        self.until = now+45
        for _,d in selected:
            key = d['id']
            job = dict(actor=actor,device=d['name'],id=secrets.token_hex(16),kind=kind,
                       value=value,path=path,label=label,sent=False,result='',
                       expires=now+(2 if kind=='key' else 22))
            self.queues[key].append(job)
            self.last[key] = (label+' · 等待接收', timestamp())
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
