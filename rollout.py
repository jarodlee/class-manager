"""Only the local, signed ClassPower release can be distributed."""
import hashlib,json,re,secrets,os,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def number(v):
    if not isinstance(v,str) or not re.fullmatch(r'[1-9][0-9]{0,2}(?:\.(?:0|[1-9][0-9]{0,2})){2}',v): return ()
    return tuple(map(int,v.split('.')))

def verify(folder=Path('.')):
    r=json.loads((folder/'release.json').read_text())
    v=r['version']
    digest=hashlib.sha256((folder/'ClassPowerSetup.exe').read_bytes()).hexdigest()
    if not number(v) or r['sha256']!=digest: raise ValueError('Invalid release')
    pub=Ed25519PublicKey.from_public_bytes(bytes.fromhex(Path('release.pub').read_text()))
    pub.verify(bytes.fromhex(r['signature']),f'ClassPower/windows-amd64/{v}/{digest}'.encode())
    return r

release=verify()
version=release['version']
# Only opted-in installations advance the whole roster on release activation.
AUTO_PUBLISH=os.getenv('WOL_AUTO_PUBLISH')=='1'
packages={version:(release,Path('ClassPowerSetup.exe'))}
archive=Path('previous')
# Multiple signed releases can still have approved jobs when a new installer ships.
for folder in [archive, *sorted(archive.glob('*'))]:
    if folder!=archive and not number(folder.name):continue
    if not (folder/'release.json').is_file():continue
    previous=verify(folder)
    older=previous['version']
    if folder!=archive and folder.name!=older:raise ValueError('Archive version mismatch')
    if number(older)<number(version):
        packages.setdefault(older,(previous,folder/'ClassPowerSetup.exe'))

file=Path(os.getenv('STATE_DIRECTORY','/var/lib/wolpanel'))/'rollout.json'
state=json.loads(file.read_text()) if file.exists() else {}
records=state.setdefault('devices',{})
def save():
    tmp=file.with_suffix('.tmp')
    tmp.write_text(json.dumps(state))
    tmp.replace(file)

def record(d):
    return records.setdefault(d['id'],{})

# All callers run under panel.lock. A reservation starts at handoff, never at publish.
MAX_DOWNLOADS = 4
RETRY_AFTER = 12
REQUEST_WINDOW = 48
INSTALL_WINDOW = 240

def expire(r):
    if not r.get('ticket'):
        return
    waiting = r['status']=='等待下载'
    if time.time()-r['start'] > (REQUEST_WINDOW if waiting else INSTALL_WINDOW):
        r.pop('ticket')
        r['status'] = '超时，未请求安装包' if waiting else '超时，未确认更新'
        save()

def capacity():
    # Include approved older releases. Age abandoned reservations even on offline devices.
    active = 0
    for item in records.values():
        if item.get('ticket'):
            expire(item)
            if item.get('ticket') and item['status']!='安装中':
                active += 1
    return active < MAX_DOWNLOADS

def instruction(r):
    return dict(action='update',id=r['ticket'],mac=r['mac'],release=packages[r['target']][0])

def busy(d):
    r=record(d)
    expire(r)
    return 'ticket' in r

def status(d,online=False):
    r=record(d)
    expire(r)
    v=r.get('version','')
    if v=='legacy':return '旧版 · 需首次覆盖安装'
    if number(v)>=number(version):return '已是最新' if v==version else '版本较新'
    if online and r.get('target') in packages and r.get('status')=='等待接入':
        return '排队中'
    if r.get('target')==version:return r['status']
    if r.get('target') in packages and r.get('status'):
        return r['target']+' · '+r['status']
    return '可更新' if v else '未上报版本'

def candidates(devices):
    selected={}
    for key,d in devices.items():
        r=record(d)
        if d['disabled'] or busy(d) or r.get('version')=='legacy' or number(r.get('version'))>=number(version):continue
        if r.get('target')==version and r.get('status')=='等待接入':continue
        selected[key]=d
    return selected

def publish(devices):
    if verify()!=release:
        raise ValueError('Release changed since startup')
    count=0
    for d in candidates(devices).values():
        r=record(d)
        r.pop('next_target',None)
        r.update(target=version,status='等待接入')
        count+=1
    save()
    return count

def auto_publish(devices):
    """Run once before serving requests. Persist the queue and high-water mark together."""
    if not AUTO_PUBLISH or number(version)<=number(state.get('auto_version')):
        return
    if verify()!=release:
        raise ValueError('Release changed since startup')
    queued=deferred=0
    for d in devices.values():
        if d['disabled']:continue
        r=record(d)
        if r.get('version')=='legacy' or number(r.get('version'))>=number(version):continue
        # Includes jobs and failures already recorded by a manual all-device publish.
        if number(r.get('target'))>=number(version):continue
        if r.get('ticket'):
            r['next_target']=version
            deferred+=1
        else:
            r.pop('next_target',None)
            r.update(target=version,status='等待接入')
            queued+=1
    state['auto_version']=version
    save()
    print(f'自动全量下发 {version} · 新登记 {queued} 台 · 等待旧任务结束 {deferred} 台',flush=True)

def advance_deferred(r):
    if not r.get('ticket') and r.get('next_target')==version:
        r.pop('next_target')
        if r.get('version')!='legacy' and number(r.get('version'))<number(version):
            r.update(target=version,status='等待接入')

def school_report(r, data):
    # Client reports are diagnostic only. Never accept an address, path or command.
    policy=data.get('schoolPolicy')
    repair=('ok','repaired','failed','blocked','disabled','error','invalid')
    allowed=('set','conflict','waiting','disabled','error')
    fields=('firefox','chrome','edge','firefoxHome')
    if (r.get('schoolTrust') and isinstance(policy,dict)
        and type(policy.get('cycle')) is int and 0<policy['cycle']<2**40
        and policy.get('repair') in repair
        and (policy['repair'] not in ('ok','repaired') or r['schoolTrust']=='installed')
        and all(policy.get(k,'waiting') in allowed for k in fields)):
        if r.get('policyCycle')!=policy['cycle']:
            r['policyCycle']=policy['cycle']
            r['policyAt']=int(time.time())
            if policy['repair']=='repaired':
                r['repairedAt']=r['policyAt']
        r['schoolPolicy']={k:policy[k] for k in ('repair',*fields) if k in policy}
    else:
        for k in ('schoolPolicy','policyAt','policyCycle'):
            r.pop(k,None)

def heartbeat(d,data,mac,ip):
    r=record(d)
    expire(r)
    prior=r.copy()
    v=data.get('version')
    if not number(v):v='legacy'
    r['version']=v
    trust=data.get('schoolTrust')
    if trust in ('installed','missing','unavailable'):
        r['schoolTrust']=trust
    else:
        r.pop('schoolTrust',None)
    school_report(r,data)
    advance_deferred(r)
    target=r.get('target')
    if v=='legacy' or number(v)>=number(version) or (target in packages and number(v)>=number(target)):
        r.pop('ticket',None)
        if r.pop('target',None):
            r['status']='已确认更新' if v!='legacy' else '旧版'
    elif r.get('ticket') and data.get('ack')==r['ticket']:
        reason=data.get('result')
        if reason=='installing':r['status']='安装中'
        else:
            r.pop('ticket')
            r['status']={'signature':'签名未通过','location':'安装目录异常','integrity':'安装包校验失败','download':'下载失败','launch':'安装任务启动失败'}.get(reason,'更新失败')
    elif not d['job'] and target in packages:
        if not r.get('ticket') and r.get('status')=='等待接入' and capacity():
            r.update(ticket=secrets.token_hex(24),start=time.time(),ip=ip,mac=mac,
                     status='等待下载',retried=False)
            save()
            return instruction(r)
        # Recover a lost heartbeat response once. Never reissue after the first package GET.
        if (r.get('ticket') and r['status']=='等待下载' and not r.get('retried')
                and r['ip']==ip and r['mac']==mac and time.time()-r['start']>=RETRY_AFTER):
            r['retried']=True
            save()
            return instruction(r)
    # An older release may just have completed or failed on this heartbeat.
    advance_deferred(r)
    if prior!=r:save()

def authorize(d,ip,mac,ticket):
    r=record(d)
    if not busy(d) or r.get('target') not in packages or r.get('ip')!=ip or r.get('mac')!=mac:return False
    if r['status']!='等待下载' or not secrets.compare_digest(r['ticket'],ticket):return False
    r['start']=time.time()
    r['status']='已请求安装包'
    save()
    return True
