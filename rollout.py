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
# A staged release must not silently upgrade or discard an older approved queue.
packages={version:(release,Path('ClassPowerSetup.exe'))}
archive=Path('previous')
if (archive/'release.json').is_file():
    previous=verify(archive)
    if number(previous['version'])<number(version):
        packages[previous['version']]=(previous,archive/'ClassPowerSetup.exe')

file=Path(os.getenv('STATE_DIRECTORY','/var/lib/wolpanel'))/'rollout.json'
state=json.loads(file.read_text()) if file.exists() else {}
records=state.setdefault('devices',{})
def save():
    tmp=file.with_suffix('.tmp')
    tmp.write_text(json.dumps(state))
    tmp.replace(file)

def record(d):
    return records.setdefault(d['id'],{})

def expire(r):
    if r.get('ticket') and time.time()-r['start']>240:
        r.pop('ticket')
        r['status']='超时，未确认更新'
        save()

def busy(d):
    r=record(d)
    expire(r)
    return 'ticket' in r

def status(d):
    r=record(d)
    expire(r)
    v=r.get('version','')
    if v=='legacy':return '旧版 · 需首次覆盖安装'
    if number(v)>=number(version):return '已是最新' if v==version else '版本较新'
    if r.get('target')==version:return r['status']
    if r.get('target') in packages and (r.get('ticket') or r.get('status')=='等待接入'):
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
        r.update(target=version,status='等待接入')
        count+=1
    save()
    return count

def heartbeat(d,data,mac,ip):
    r=record(d)
    expire(r)
    prior=r.copy()
    v=data.get('version')
    if not number(v):v='legacy'
    r['version']=v
    target=r.get('target')
    if v=='legacy' or number(v)>=number(version) or (target in packages and number(v)>=number(target)):
        r.pop('ticket',None)
        r.pop('target',None)
    elif r.get('ticket') and data.get('ack')==r['ticket']:
        reason=data.get('result')
        if reason=='installing':r['status']='安装中'
        else:
            r.pop('ticket')
            r['status']={'signature':'签名未通过','location':'安装目录异常','integrity':'安装包校验失败','download':'下载失败','launch':'安装任务启动失败'}.get(reason,'更新失败')
    elif not d['job'] and target in packages and r.get('status')=='等待接入':
        r.update(ticket=secrets.token_hex(24),start=time.time(),ip=ip,mac=mac,status='等待下载')
        save()
        return dict(action='update',id=r['ticket'],mac=mac,release=packages[target][0])
    if prior!=r:save()

def authorize(d,ip,mac,ticket):
    r=record(d)
    if not busy(d) or r.get('target') not in packages or r.get('ip')!=ip or r.get('mac')!=mac:return False
    if not secrets.compare_digest(r['ticket'],ticket):return False
    r['status']='已请求安装包'
    save()
    return True
