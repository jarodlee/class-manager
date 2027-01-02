import json
import time
import ssl
import walls
import sys
from wechat_bridge import Bridge
import rollout
from cards import Cards
from tls_queue import enable_parallel_tls
from flask import Flask,request,session,abort,redirect,render_template,jsonify,send_file
from cheroot.wsgi import Server
from cheroot.ssl.builtin import BuiltinSSLAdapter
from pathlib import Path
from collections import Counter,defaultdict
from threading import RLock,Thread
from time import monotonic as now,sleep,strftime
from concurrent.futures import ThreadPoolExecutor
import re,secrets,hashlib,hmac,socket,subprocess,os,logging
app=Flask(__name__,template_folder='.')
app.config.update(SECRET_KEY=secrets.token_bytes(32),MAX_CONTENT_LENGTH=12*1024*1024,SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict',SESSION_COOKIE_NAME='__Host-wol',PERMANENT_SESSION_LIFETIME=28800)
config=Path(os.environ.get('WOL_CONFIG','/etc/wolpanel'))
host=os.environ['WOL_HOST']
prefix=host.rsplit('.',1)[0]+'.'
macip=os.environ.get('WOL_TRUSTED_IP','')
trusted=os.environ.get('WOL_TRUSTED_MAC','').lower()
lock=RLock()
salt,digest=(config/'password.hash').read_text().split()
fails=defaultdict(list)
devices={}
owners={}
hints={}
checked_at=-1000
last_view=-1000
last_check=''
lines=[l.split() for l in Path('mac_list.txt').read_text().splitlines() if l.strip()]
counts=Counter(n for n,m in lines)
for n,m in sorted(lines):
    macs=m.lower().split(';')
    k=macs[0].replace(':','')
    for mac in macs:
        assert re.fullmatch('([0-9a-f]{2}:){5}[0-9a-f]{2}',mac) and mac not in owners
        owners[mac]=k
    if re.fullmatch('[A-H][1-6]',n):
        hints[k]=prefix+str(ord(n[0])-64)+n[1]
    special={'B1':'234','G7':'77','H7':'78'}
    if n in special: hints[k]=prefix+special[n]
    if n=='教师机': hints[k]=prefix+'4'
    devices[k]=dict(id=k,name=n if counts[n]==1 else n+' · '+k[-4:].upper(),macs=macs,disabled='停用' in n,
                    seen=-1000,beat=-1000,ip='',note='',job=None,uptime=0)

seat_ips=set(hints.values())
pages={'/traffic':'traffic','/':'students','/teachers':'teachers','/ungrouped':'ungrouped','/wallpapers':'library','/wechat':'wechat','/software':'software'}
labels={'traffic':'访问简报','students':'学生电脑','teachers':'教师电脑','ungrouped':'未分组','library':'壁纸库','software':'软件控制'}
enrollment=Path(os.environ.get('STATE_DIRECTORY','/var/lib/wolpanel'))/'enrolled.json'
newcomers=json.loads(enrollment.read_text()) if enrollment.exists() else {}

# Keep original address hints and multiple interfaces independent of display names.
profiles_file=enrollment.with_name('profiles.json')
profiles=json.loads(profiles_file.read_text()) if profiles_file.exists() else {}
for key,profile in profiles.items():
    if key in devices:devices[key]['name']=profile['name']

def save_enrollment():
    tmp=enrollment.with_suffix('.new')
    tmp.write_text(json.dumps(newcomers,ensure_ascii=False))
    tmp.replace(enrollment)

router_file=Path(os.environ.get('WOL_CONFIG','/etc/wolpanel'))/'routers.json'
routers=json.loads(router_file.read_text()) if router_file.exists() else {}

def add_device(key,entry):
    mac=entry['mac']
    if not entry.get('routed'):
        owners[mac]=key
        hints[key]=entry['ip']
    devices[key]=dict(id=key,name=entry['name'],macs=[mac],disabled=False,routed=bool(entry.get('routed')),
                      seen=-1000,beat=-1000,ip='',note='',job=None,uptime=0)

for key,entry in list(newcomers.items()):
    # Older routed installations defaulted to ungrouped. Preserve explicit moves.
    if entry.get('routed') and entry['group']=='ungrouped' and not entry.get('manual_group'):
        entry['group']='teachers'
    if not entry.get('routed') and entry['mac'] in owners:del newcomers[key]
    else:add_device(key,entry)

def enroll(ip,mac,v):
    # The only identity admitted is the observed LAN interface, never other submitted NICs.
    if not rollout.number(v) or not re.fullmatch('([0-9a-f]{2}:){5}[0-9a-f]{2}',mac) or int(mac[:2],16)&1 or mac=='00:00:00:00:00:00':abort(403)
    key=mac.replace(':','')
    entry=dict(mac=mac,ip=ip,group='ungrouped',name='电脑 · '+key[-6:].upper())
    newcomers[key]=entry
    save_enrollment()
    add_device(key,entry)

def routed_key(ip, observed, desktop=False):
    # Never trust a forwarded address, a WAN address alone or a self-reported LAN MAC.
    if ip not in routers and observed not in routers.values():
        return None
    if not observed or routers.get(ip)!=observed:
        abort(403)
    proof=request.headers.get('X-ClassPower-Identity','')
    if not re.fullmatch('[0-9a-f]{64}',proof):
        abort(403)
    if not desktop:
        proof=hashlib.sha256(('desktop:'+proof).encode()).hexdigest()
    return 'r-'+hashlib.sha256(('id:'+proof).encode()).hexdigest()[:32]

# Hyper-V, VMware, VirtualBox and other temporary interfaces can disappear
# between installation and the next login. Prefer a stable adapter at enrollment.
def virtual_nic(mac):
    return mac.startswith(('00:15:5d:', '00:50:56:', '00:0c:29:', '00:05:69:',
                           '00:1c:14:', '08:00:27:', '00:16:3e:', '00:1c:42:'))

def routed_nics(macs):
    valid=[m for m in macs if isinstance(m,str) and re.fullmatch('([0-9a-f]{2}:){5}[0-9a-f]{2}',m)
           and not int(m[:2],16)&1 and m!='00:00:00:00:00:00' and m not in routers.values()]
    return sorted(valid,key=lambda m:(virtual_nic(m), bool(int(m[:2],16)&2)))

def repair_virtual_nic(key, d, entry, macs, version):
    # A local administrator must opt in this exact enrollment for one change.
    # Never take that authorization from the agent or a desktop request.
    until=entry.get('repairVirtualUntil',0)
    if (not virtual_nic(entry['mac']) or not 0 < until-time.time() <= 600
        or rollout.number(version)<(1,4,1) or managed(d) or d['job'] or rollout.busy(d)):
        return False
    reserved=set(owners) | {row['mac'] for row in newcomers.values()}
    candidates=[m for m in routed_nics(macs) if not virtual_nic(m)
                and not int(m[:2],16)&2 and m not in reserved]
    if not candidates:
        return False
    replacement=dict(entry,mac=candidates[0])
    replacement.pop('repairVirtualUntil')
    newcomers[key]=replacement
    try:
        save_enrollment()
    except OSError:
        newcomers[key]=entry
        raise
    d['macs']=[replacement['mac']]
    logging.warning('NAT adapter correction device=%s',hashlib.sha256(key.encode()).hexdigest()[:10])
    return True

def routed_device(key,ip,macs=None,version=None):
    # Called under lock. Only a heartbeat may register a fresh installation.
    if key not in newcomers:
        if rollout.number(version)<(1,4,1) or not isinstance(macs,list):
            abort(403)
        mac=next(iter(routed_nics(macs)),None)
        if not mac or len(newcomers)>=1000:
            abort(403)
        entry=dict(routed=True,mac=mac,ip=ip,group='teachers',name='路由电脑 · '+key[-8:].upper())
        newcomers[key]=entry
        try:
            save_enrollment()
        except OSError:
            del newcomers[key]
            raise
        add_device(key,entry)
    d=devices[key]
    entry=newcomers[key]
    if not d.get('routed') or entry['ip']!=ip or d['disabled']:
        abort(403)
    if macs is not None and entry['mac'] not in macs:
        if not repair_virtual_nic(key,d,entry,macs,version):
            if version and now()-d.get('nic_warning',-300)>=300:
                d['nic_warning']=now()
                logging.warning('NAT adapter missing device=%s count=%d',
                                hashlib.sha256(key.encode()).hexdigest()[:10],len(macs))
            abort(403)
    return d,newcomers[key]['mac']

def neigh(ip=None):
    args=['/usr/sbin/ip','-4','neigh','show']+([ip] if ip else [])+['dev',os.environ.get('WOL_INTERFACE','eth0')]
    rows=subprocess.check_output(args,text=True,timeout=2).splitlines()
    return {p[0]:p[p.index('lladdr')+1].lower() for row in rows if 'lladdr' in (p:=row.split()) and p[-1] not in ('FAILED','INCOMPLETE')}

def probe(ip):
    return subprocess.run(['/usr/bin/ping','-n','-c1','-W1',ip],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3).returncode==0

def arp_presence():
    # Fixed target list and raw socket permissions stay outside the web service.
    found={}
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(8)
            s.connect('/run/wolpanel-arp.sock')
            with s.makefile() as stream:
                for line in stream:
                    fields=line.split()
                    if len(fields)>=2 and fields[0] in seat_ips and fields[1].lower() in owners:
                        found[fields[0]]=fields[1].lower()
    except OSError:
        logging.exception('ARP unavailable; continuing with ping')
    return found

def monitor():
    global last_check,checked_at
    pool=ThreadPoolExecutor(13)
    active=False
    while True:
        try:
            entries=neigh()
            with lock:
                active=now()-last_view<55 or any(d['job'] for d in devices.values())
                for ip,m in entries.items():
                    if m in owners and ip.startswith(prefix): hints[owners[m]]=ip
                ips=seat_ips|set(hints.values())|{i for i,m in entries.items() if m in owners}
            if active:
                arp=pool.submit(arp_presence)
                alive=[i for i,ok in zip(sorted(ips),pool.map(probe,sorted(ips))) if ok]
                mapping=neigh()
                responses={i:mapping.get(i) for i in alive}
                responses.update(arp.result())
                with lock:
                    for i,m in responses.items():
                        key=owners.get(m)
                        if key:devices[key].update(seen=now(),ip=i)
                    last_check=strftime('%H:%M:%S')
                    checked_at=now()
                    for d in devices.values(): refresh(d)
        except Exception: logging.exception('monitor')
        sleep(5 if active else 1)

def managed(d):return now()-d['beat']<25
def online(d):return managed(d) or now()-d['seen']<24
def refresh(d):
    j=d['job']
    if not j:return
    elapsed=now()-j['start']
    a=j['action']
    msg=None
    if a=='wake' and online(d): msg='已上线 · '+('系统已响应' if managed(d) else '网络已响应')
    elif j.get('sent') and a=='restart' and managed(d) and d['uptime']+5<j['up']+elapsed: msg='重启成功 · 系统已响应'
    elif j.get('sent') and a=='shutdown' and not online(d) and elapsed>35:msg='已离线 · 请核实电源'
    elif a!='wake' and not j.get('sent') and elapsed>20:msg='客户端未接收，指令已取消'
    elif elapsed>150:msg='超时 · 未确认结果'
    if msg:d.update(note=strftime('%H:%M')+' '+msg,job=None)

@app.before_request
def guard():
    secure=request.is_secure
    if request.host!=host+(':5443' if secure else ':5000'):abort(403)
    ip=request.remote_addr
    limit={'/agent/desktop':1048576, '/traffic/ingest':65536}.get(request.path,8192)
    if request.path!='/walls/upload' and request.method=='POST' and (request.content_length is None or request.content_length>limit):abort(413)
    if request.path=='/favicon.ico':return '',204
    if request.path in ('/agent','/agent/package','/agent/desktop'):
        if not secure or not ip.startswith(prefix):abort(403)
        return
    request.local_mac=bool(macip and trusted) and ip==macip and neigh(macip).get(macip)==trusted
    if request.path in ('/client','/fix') and request.method in ('GET','HEAD'):
        if request.path=='/fix' and not ip.startswith(prefix):abort(403)
        if secure or request.local_mac:return
        return redirect('https://'+host+':5443'+request.path)
    if not secure and not request.local_mac:
        if request.method in ('GET','HEAD') and request.path in pages:return redirect('https://'+host+':5443'+request.path)
        abort(403)
    if request.method=='POST' and request.headers.get('Origin')!=request.host_url.rstrip('/'):abort(403)
    if request.path=='/login' and secure:return
    if not request.local_mac and not session.get('auth'):
        if request.path in pages:
            session['destination']=request.path
            return redirect('/login')
        abort(401)
    if request.path in ('/traffic','/traffic/data','/traffic/ingest') and not request.local_mac:abort(403)
    if request.method=='POST' and request.headers.get('X-Panel')!='1':abort(403)

@app.after_request
def headers(r):
    r.headers.update({'Cache-Control':'no-store','X-Frame-Options':'DENY','X-Content-Type-Options':'nosniff','Referrer-Policy':'strict-origin','Content-Security-Policy':"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"})
    return r

@app.route('/login',methods=['GET','POST'])
def login():
    if not request.is_secure:abort(403)
    error=''
    if request.method=='POST':
        ip=request.remote_addr
        with lock:
            fails[ip]=[t for t in fails[ip] if now()-t<300]
            if len(fails[ip])>=6:return render_template('index.html',login=True,release=rollout.version,error='尝试次数过多，请 5 分钟后再试'),429
            fails[ip].append(now())
        value=hashlib.pbkdf2_hmac('sha256',request.form.get('password','').encode(),salt.encode(),600000).hex()
        if hmac.compare_digest(value,digest):
            with lock:fails.pop(ip,None)
            destination=session.get('destination') if session.get('destination') in pages else '/'
            session.clear()
            session.permanent=True
            session['auth']=True
            return redirect(destination)
        error='密码不正确，请重试'
    return render_template('index.html',login=True,release=rollout.version,error=error)

@app.post('/logout')
def logout():
    session.clear()
    return jsonify(ok=True)

def membership(d):
    if d['id'] in newcomers:return newcomers[d['id']]['group']
    if d['id'] in profiles:return profiles[d['id']]['group']
    return 'teachers' if d['name']=='教师机' or d['name'].startswith('口语测试电脑') else 'students'

def screen_mode(d):
    profile=newcomers.get(d['id'], profiles.get(d['id'], {}))
    return profile.get('screenMode','auto')

def screen_building(d):
    if membership(d)!='teachers':return ''
    mode=screen_mode(d)
    if mode!='auto':return '' if mode=='normal' else mode
    name=d['name']
    if not re.search('智慧屏|大屏',name):return ''
    if re.search(r'南(?:楼|[0-9一二三四五六七八九十]+楼)',name):return 'south'
    if re.search(r'北(?:楼|[0-9一二三四五六七八九十]+楼)',name):return 'north'
    return 'unknown'

def teacher_networks():
    # Use persisted gateway addresses even while the clients are offline.
    addresses=set(routers)
    addresses.update(e['ip'] for e in newcomers.values() if e.get('routed') and e['group']=='teachers')
    return sorted(addresses,key=lambda ip:tuple(map(int,ip.split('.'))))

def group_devices(group):
    if group not in ('students','teachers','ungrouped'):abort(400)
    with lock:return {k:d for k,d in devices.items() if membership(d)==group}

@app.post('/enrollment')
def edit_enrollment():
    data=request.get_json()
    if not isinstance(data,dict):abort(400)
    key=data.get('id')
    with lock:
        if not isinstance(key,str) or key not in devices:abort(404)
        return update_enrollment(devices[key],data) or jsonify(ok=True)

def update_enrollment(d,data):
    """Caller holds the panel lock and resolves the authorized device."""
    key=d['id']
    name=data.get('name')
    if not isinstance(name,str) or not 1<=len(name.strip())<=30 or not name.strip().isprintable():
        return jsonify(error='请填写 1 到 30 个可显示的字符。'),400
    group_devices(data.get('group'))
    name=name.strip()
    if d['job'] or rollout.busy(d):
        return jsonify(error='电脑正在执行任务，请稍后再试。'),409
    if data.get('from')!=membership(d) or data.get('previous',d['name'])!=d['name']:
        return jsonify(error='名称或分组已变化，请关闭后重新打开。'),409
    if any(row['name'].casefold()==name.casefold() and row is not d for row in devices.values()):
        return jsonify(error='已有同名电脑，请换一个名称。'),409
    current=screen_mode(d)
    if data.get('previousScreenMode',current)!=current:
        return jsonify(error='教师分区已变化，请关闭后重新打开。'),409
    mode=data.get('screenMode',current if data['group']=='teachers' else 'auto')
    if mode not in ('auto','normal','south','north','unknown') or (mode!='auto' and data['group']!='teachers'):
        abort(400)
    if key in newcomers:
        prior=newcomers[key]
        newcomers[key]=dict(prior,group=data['group'],name=name,screenMode=mode)
        if prior.get('routed') and prior['group']!=data['group']:
            newcomers[key]['manual_group']=True
        try:save_enrollment()
        except OSError:
            newcomers[key]=prior
            raise
    else:
        profile=dict(group=data['group'],name=name,screenMode=mode)
        tmp=profiles_file.with_suffix('.new')
        tmp.write_text(json.dumps({**profiles,key:profile},ensure_ascii=False))
        tmp.replace(profiles_file)
        profiles[key]=profile
    d['name']=name
    return None

@app.get('/traffic')
@app.get('/software')
@app.get('/wallpapers')
@app.get('/ungrouped')
@app.get('/teachers')
@app.get('/')
def index():
    global last_view
    group=pages[request.path]
    if group not in ('library','software','traffic'):last_view=now()
    return render_template('index.html',local=request.local_mac,group=group,
                           label=labels[group],release=rollout.version)

@app.post('/traffic/ingest')
def traffic_ingest():
    if not request.is_secure or not request.local_mac:abort(403)
    if not wechat.mobile.origin:abort(404)
    return wechat.mobile.traffic.ingest()

@app.get('/traffic/data')
def traffic_data():
    if not wechat.mobile.origin:abort(404)
    return wechat.mobile.traffic.report(request.args)

@app.get('/client')
def client():
    return send_file('ClassPowerSetup.exe',as_attachment=True,mimetype='application/octet-stream')

@app.get('/fix')
def manual_repair():
    # Only serve the matching installer. Never put this in the automatic queue.
    path=Path(app.root_path)/f'ClassPowerRepair-{rollout.version}.exe'
    if not path.is_file():abort(404)
    return send_file(path,as_attachment=True,mimetype='application/octet-stream')

@app.get('/state')
def state():
    global last_view
    last_view=now()
    with lock:
        rows=[]
        group=request.args.get('group','students')
        for d in group_devices(group).values():
            refresh(d)
            rows.append(dict(routed=d.get('routed',False),enrolled=d['id'] in newcomers,last_ip=newcomers.get(d['id'],{}).get('ip',''),id=d['id'],name=d['name'],macs=d['macs'],ip=d['ip'] if online(d) else '',disabled=d['disabled'],online=online(d),managed=managed(d),note=d['note'],busy=bool(d['job']) or rollout.busy(d),version=rollout.record(d).get('version',''),update=rollout.status(d,managed(d)),wall=walls.report(d)))
            if group=='teachers':
                rows[-1].update(screenMode=screen_mode(d),building=screen_building(d))
            rows[-1].update(cards.metadata(d,request.local_mac))
        return jsonify(rows=rows,teacherRouters=teacher_networks() if group=='teachers' else [],
                       routerNames=wechat.router_names() if group=='teachers' else {},
                       release=rollout.version,checked=last_check if now()-checked_at<25 else "")

def wake(d):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1)
        for m in d['macs']:
            s.sendto(b'\xff'*6+bytes.fromhex(m.replace(':',''))*16,(prefix+'255',9))

def power_targets(a, rows):
    eligible=[]
    for d in rows:
        refresh(d)
        if d['disabled'] or d['job'] or rollout.busy(d):continue
        if a=='wake':
            if d.get('routed') or online(d):continue
        elif not managed(d):continue
        eligible.append(d)
    return eligible

def queue_power(a, eligible, actor):
    count=0
    for d in eligible:
        if a=='wake':
            try:wake(d)
            except OSError:
                d['note']='唤醒包发送失败'
                continue
        d.update(job=dict(action=a,start=now(),id=secrets.token_hex(12),up=d['uptime']),note='已发送 · 等待上线' if a=='wake' else '等待客户端接收')
        print(strftime('%F %T'),actor,a,d['name'],flush=True)
        count+=1
    return count

@app.post('/action')
def action():
    data=request.get_json()
    k,a=data.get('id'),data.get('action')
    with lock:
        selected=group_devices(data.get('group'))
        if a not in ('wake','restart','shutdown') or not isinstance(k,str) or (k!='all' and k not in selected):abort(400)
        eligible=power_targets(a,selected.values() if k=='all' else [selected[k]])
        if k=='all' and a in ('shutdown','restart'):
            # Require an exact match to the list reviewed in the confirmation dialog.
            if not eligible or data.get('targets')!=sorted(d['id'] for d in eligible):abort(409)
        count=queue_power(a,eligible,request.remote_addr)
    return jsonify(count=count)

@app.get('/agent/package')
def package():
    ip=request.remote_addr
    mac=neigh(ip).get(ip)
    key=routed_key(ip,mac)
    with lock:
        if key:
            d,mac=routed_device(key,ip)
        else:
            if mac not in owners:abort(403)
            d=devices[owners[mac]]
        if d['disabled'] or not rollout.authorize(d,ip,mac,request.headers.get('X-Update-ID','')):abort(403)
        package_path=rollout.packages[rollout.record(d)['target']][1]
    return send_file(package_path,as_attachment=True,mimetype='application/octet-stream')

@app.get('/walls')
def library():return walls.library()

@app.post('/walls/upload')
def upload():return walls.upload()

@app.get('/walls/image/<key>')
def preview(key):return walls.preview(key)

@app.post('/walls/delete/<key>')
def delete_image(key):return walls.remove(key)

@app.post('/walls/send')
def send_wall():
    data=request.get_json()
    with lock:return walls.assign(group_devices(data.get('group')),data)

@app.after_request
def desktop_diagnostics(response):
    # Metadata only. Never log an image, identity header or task token.
    if request.path == '/agent/desktop' and response.status_code >= 400:
        logging.warning('desktop rejected peer=%s bytes=%s status=%d',
                        request.remote_addr, request.content_length, response.status_code)
    return response

@app.post('/agent/desktop')
def desktop():
    ip=request.remote_addr
    mac=neigh(ip).get(ip)
    data=request.get_json()
    if not isinstance(data,dict) or not isinstance(data.get('macs'),list):abort(403)
    key=routed_key(ip,mac,desktop=True)
    if key:
        with lock:d,mac=routed_device(key,ip,data['macs'])
    else:
        if mac not in owners or mac not in data['macs']:abort(403)
        d=devices[owners[mac]]
        if d['disabled']:abort(403)
    if data.get('status')=='snapshot':
        return cards.receive(d,data)
    if request.content_length>8192:abort(413)
    if data.get('status')=='controls':
        with lock:return wechat.software.poll(d,data,mac)
    return walls.desktop(d,data)

@app.post('/agent')
def agent():
    data=request.get_json()
    ip=request.remote_addr
    mac=neigh(ip).get(ip)
    if not mac or not isinstance(data,dict) or not isinstance(data.get('macs'),list):abort(403)
    key=routed_key(ip,mac)
    if not key and mac not in data['macs']:abort(403)
    up=data.get('uptime')
    if type(up)!=int or up<0:abort(400)
    with lock:
        if key:
            d,mac=routed_device(key,ip,data['macs'],data.get('version'))
        else:
            if mac not in owners:enroll(ip,mac,data.get('version'))
            d=devices[owners[mac]]
        entry=newcomers.get(d['id'])
        if entry and entry['ip']!=ip:
            entry['ip']=ip
            save_enrollment()
            hints[d['id']]=ip
        if d['disabled']:abort(403)
        cards.heartbeat(d,data)
        d.update(beat=now(),ip=ip,uptime=up)
        wechat.software.heartbeat(d)
        refresh(d)
        update=rollout.heartbeat(d,data,mac,ip)
        if update:return jsonify(update)
        j=d['job']
        if j and j['action']!='wake':
            if not j.get('sent'):
                j['sent']=True
                d['note']='已下发 · 等待'+('重启' if j['action']=='restart' else '关机')
                return jsonify(id=j['id'],action=j['action'],mac=mac)
            if data.get('ack')==j['id'] and data.get('result')!='accepted':
                d.update(job=None,note='系统拒绝操作')
        return jsonify(wechat.software.desktop_request(d,mac) if not d['job'] else {})

cards=Cards(sys.modules[__name__])
wechat=Bridge(sys.modules[__name__])

class MigrationTLS(BuiltinSSLAdapter):
    """Temporary certificate selection for registered, fixed-IP legacy clients only.

    Both contexts enforce the same HTTPS policy. Peer addresses never grant
    access. Use a frozen roster to avoid enrolling new hosts into legacy TLS.
    """
    def __init__(self, folder):
        super().__init__(str(folder/'cert.pem'),str(folder/'key.pem'))
        file=folder/'legacy-tls.json'
        self.by_ip={}
        self.retry_after={}
        self.retry_peers=set()
        if file.exists():
            migration=json.loads(file.read_text())
            self.cutover=rollout.number(migration['minimum'])
            if not self.cutover:raise ValueError('Invalid TLS cutover version')
            for key,ip in migration['peers'].items():
                if key in devices and not devices[key]['disabled']:
                    self.by_ip.setdefault(ip,[]).append(key)
            # Only explicitly diagnosed peers may retry with the old pin.
            self.retry_peers={ip for ip in migration.get('retryPeers',[]) if ip in self.by_ip}
            if self.by_ip:
                self.legacy=BuiltinSSLAdapter(str(folder/'legacy-cert.pem'),str(folder/'legacy-key.pem'))

    def use_legacy(self,ip):
        for key in self.by_ip.get(ip,()):
            version=rollout.number(rollout.records.get(key,{}).get('version'))
            if version and version<self.cutover:return True
        return False

    def wrap(self,sock):
        if not self.by_ip:return super().wrap(sock)
        ip=sock.getpeername()[0]
        if self.use_legacy(ip) or self.retry_after.get(ip,0)>now():
            return self.legacy.wrap(sock)
        try:
            return super().wrap(sock)
        except ssl.SSLError as exc:
            if ip not in self.retry_peers or exc.reason!='SSLV3_ALERT_BAD_CERTIFICATE':raise
            # No retry on this socket. The next connection uses the original
            # certificate for one hour. Neither context disables verification.
            self.retry_after[ip]=now()+3600
            logging.warning('TLS migration: client %s rejected new chain, retry in one hour',ip)
            return None,{}


if __name__=='__main__':
    tls=Server((host,5443),app,numthreads=20,timeout=15,request_queue_size=128)
    enable_parallel_tls(tls, MigrationTLS(config))
    http=Server((host,5000),app)
    tls.prepare()
    http.prepare()
    rollout.auto_publish(devices)
    Thread(target=monitor,daemon=True).start()
    Thread(target=http.serve,daemon=True).start()
    callback=Server(('127.0.0.1',5444),wechat.app,numthreads=4,timeout=5)
    try:
        callback.prepare()
        Thread(target=callback.serve,daemon=True).start()
    except OSError:
        logging.exception('WeChat callback unavailable')
    try:
        tls.serve()
    finally:
        tls.ssl_adapter.shutdown()
