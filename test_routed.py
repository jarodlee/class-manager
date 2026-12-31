"""Two simulated desktops behind the same NAT, no live network operations."""
import hashlib
import importlib
import json
import os
import secrets
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(WOL_CONFIG=tmp, STATE_DIRECTORY=tmp)
    root=Path(tmp)
    (root/'password.hash').write_text('test disabled')
    import panel as p
    prefix=p.host.rsplit('.',1)[0]
    ip=prefix+'.202'
    gateway='02:00:00:00:02:02'
    (root/'routers.json').write_text(json.dumps({ip:gateway}))
    # Reopen with the configured gateway and a fresh in-memory app.
    def start():
        global c
        importlib.reload(p)
        p.neigh=lambda i:{ip:gateway,p.macip:p.trusted}
        c=p.app.test_client()
    start()
    base='https://'+p.host+':5443'
    addr=dict(base_url=base,environ_base={'REMOTE_ADDR':ip})
    admin='http://'+p.host+':5000'
    opts=dict(base_url=admin,environ_base={'REMOTE_ADDR':p.macip},headers={'Origin':admin,'X-Panel':'1'})
    tokens=[secrets.token_hex(32) for _ in range(3)]
    desktop=[hashlib.sha256(('desktop:'+s).encode()).hexdigest() for s in tokens]
    macs=['02:00:00:00:05:01','02:00:00:00:05:02']
    def request(path,token,body):
        return c.post(path,headers={'X-ClassPower-Identity':token},json=body,**addr)
    def beat(i,**override):
        body=dict(macs=[macs[i]],version=p.rollout.version,uptime=70)
        return request('/agent',tokens[i],{**body,**override})
    def poll(i,status='controls',**fields):
        return request('/agent/desktop',desktop[i],dict(macs=[macs[i]],version=p.rollout.version,status=status,**fields))
    def package(i,ticket):
        return c.get('/agent/package',headers={'X-ClassPower-Identity':tokens[i],'X-Update-ID':ticket},**addr)
    assert request('/agent','',dict(macs=[macs[0]],version=p.rollout.version,uptime=60)).status_code==403
    assert beat(0,version='1.4.0').status_code==403
    assert beat(0,macs=[gateway]).status_code==403
    p.neigh=lambda i:{ip:'02:00:00:00:00:01'}
    assert beat(0).status_code==403
    start()
    assert poll(0).status_code==403 and not p.newcomers
    originals=dict(p.owners)
    assert beat(0).status_code==beat(1).status_code==200
    assert len(p.newcomers)==2 and originals==p.owners
    assert not p.group_devices('ungrouped')
    a,b=[d for d in p.group_devices('teachers').values() if d.get('routed')]
    assert c.get('/state?group=students',**opts).json['teacherRouters']==[]
    assert c.get('/state?group=teachers',**opts).json['teacherRouters']==[ip]
    assert a['id']!=b['id'] and a['ip']==b['ip']==ip and a['routed']
    from cards import device_caption
    assert device_caption(a,{'localIP':'10.1.2.3'})==a['name']+' · 10.1.2.3'
    for address in (None, 123, 'bad', '127.0.0.1', '0.0.0.0', '10.1.2.3 extra'):
        assert device_caption(b,{'localIP':address})==b['name']+' · 路由出口 '+ip
    assert beat(0,macs=[macs[1]]).status_code==403
    assert request('/agent/desktop',tokens[0],dict(macs=[macs[0]],status='check')).status_code==403
    assert poll(0,'check').status_code==204
    assert not any(secret in p.enrollment.read_text() for secret in tokens+desktop)
    assert beat(0,rates=[101,200]).status_code==200
    assert p.cards.metadata(a,True)['rates']==[101,200] and not p.cards.metadata(b,True)['rates']
    assert c.post('/software/api',json=dict(command='shot',key=a['id']),**opts).status_code==200
    assert poll(1).status_code==204
    shot=poll(0).json
    assert shot['kind']=='snapshot'
    assert poll(1,'snapshot',id=shot['id'],result='cancelled').status_code==409
    assert poll(0,'snapshot',id=shot['id'],result='cancelled').status_code==200
    def group_shot(command,network,**extra):
        return c.post('/software/api',json=dict(command=command,group='teachers',network=network,**extra),**opts)
    assert group_shot('shotPlan','').json['names']==[]
    assert group_shot('shotPlan','999').status_code==400
    def rename(name,previous='',number='202'):
        return c.post('/software/api',json=dict(command='renameRouter',number=number,
                      previous=previous,name=name),**opts)
    # A screen behind a router belongs to exactly one visible section.
    p.newcomers[b['id']]['screenMode']='north'
    screen=group_shot('shotPlan','screens').json
    assert screen['names']==[b['name']] and screen['total']==1 and '智慧屏' in screen['title']
    assert group_shot('shotPlan','202').json['total']==1
    screen=group_shot('shotPlan','screens').json
    del p.newcomers[b['id']]['screenMode']
    assert group_shot('shotGroup','screens',ticket=screen['ticket']).status_code==409
    assert group_shot('shotPlan','screens').json['total']==0
    original=dict(p.routers)
    plan=group_shot('shotPlan','202').json
    for bad in (None, [], 'x'*31, 'a\nb'):
        assert rename(bad).status_code==400
    assert rename('测试',number='').status_code==409
    assert rename('测试',number='999').status_code==409
    assert rename('  二楼办公室  ').json['name']=='二楼办公室'
    assert rename('过期修改').status_code==409
    assert p.routers==original and p.membership(b)=='teachers'
    assert c.get('/state?group=students',**opts).json['routerNames']=={}
    assert c.get('/state?group=teachers',**opts).json['routerNames']=={'202':'二楼办公室'}
    assert group_shot('shotGroup','202',ticket=plan['ticket']).status_code==409
    plan=group_shot('shotPlan','202').json
    assert '二楼办公室' in plan['title']
    assert plan['names']==[b['name']] and plan['total']==2
    assert group_shot('shotGroup','202',ticket=plan['ticket']).json['count']==1
    assert poll(0).status_code==204
    assert poll(1,'snapshot',id=poll(1).json['id'],result='cancelled').status_code==200
    # An existing unassigned NAT installation migrates without losing its identity.
    p.newcomers[a['id']].update(group='ungrouped',name='办公室测试')
    p.save_enrollment()
    start()
    assert p.wechat.router_names()=={'202':'二楼办公室'}
    assert rename('','二楼办公室').json['ok'] and not p.wechat.router_names()
    print('PASS: router name validation, concurrency, group confirmation, persistence and reset')
    assert p.devices[a['id']]['name']=='办公室测试' and a['id'] in p.group_devices('teachers')
    assert c.post('/enrollment',json=dict(id=b['id'],name='手动调组',group='ungrouped',**{'from':'teachers'}),**opts).status_code==200
    start()
    a,b=p.devices[a['id']],p.devices[b['id']]
    assert p.membership(b)=='ungrouped'
    assert c.post('/enrollment',json=dict(id=b['id'],name='手动调组',group='teachers',**{'from':'ungrouped'}),**opts).status_code==200
    p.routers[prefix+'.9']='02:00:00:00:02:09'
    p.neigh=lambda i:{ip:gateway,p.macip:p.trusted,prefix+'.9':p.routers[prefix+'.9']}
    another=dict(base_url=base,environ_base={'REMOTE_ADDR':prefix+'.9'})
    assert c.post('/agent',headers={'X-ClassPower-Identity':tokens[2]},
                  json=dict(macs=[macs[1]],version=p.rollout.version,uptime=45),**another).status_code==200
    report=c.get('/state?group=teachers',**opts).json
    assert report['teacherRouters']==[prefix+'.9',ip]
    assert sorted(d['last_ip'] for d in report['rows'] if d['routed'])==sorted([ip,ip,prefix+'.9'])
    assert not p.online(a) and not p.power_targets('wake',[a,b])
    assert a['name']=='办公室测试' and p.membership(a)=='teachers'
    assert beat(0).status_code==beat(1).status_code==200 and len(p.newcomers)==3
    for action in ('restart','shutdown'):
        res=c.post('/action',json=dict(id=a['id'],action=action,group='teachers'),**opts)
        assert res.json['count']==1 and beat(1).json=={}
        assert beat(0).json['action']==action
        a['job']=None
    w=p.walls
    w.images['demo']=dict(number='001',name='demo.jpg',key='demo')
    (w.root/'demo.jpg').write_bytes(b'test-only')
    assert c.post('/walls/send',json=dict(target=a['id'],group='teachers',key='demo'),**opts).json['count']==1
    assert beat(0).json['action']=='desktop' and beat(1).json=={}
    assert poll(1,'check').status_code==204
    assert poll(0,'check').data==b'test-only'
    state=c.post('/software/api',json=dict(command='state'),**opts).json
    assert poll(0).status_code==poll(1).status_code==200
    key=next(d['key'] for d in state['rows'] if d['name']==a['name'])
    for kind,value in [('key','left'),('volume','50'),('launch','paint')]:
        assert c.post('/software/api',json=dict(target=key,command=kind,value=value,revision=state['revision']),**opts).json['count']==1
        assert 'id' not in poll(1).json
        job=poll(0).json
        assert job['kind']==kind and job['value']==value
        poll(0,ack=job['id'],result='ok')
    r=p.rollout
    record=r.record(a)
    record['version']='1.4.0'
    assert r.publish({a['id']:a})==1
    ticket=beat(0,version='1.4.0').json['id']
    assert package(1,ticket).status_code==403 and package(0,ticket).status_code==200
    print('PASS: NAT teacher sections, migration, manual moves, isolation, credentials, persistence, desktop, power, wallpaper and package')

    # Adapter order can change while a virtual switch is being initialized.
    from unittest.mock import patch
    import time
    vm='00:15:5d:00:00:01'
    nic='00:00:5e:00:53:01'
    spare='00:00:5e:00:53:02'
    assert p.routed_nics([vm,macs[0],nic,gateway,None])[0]==nic
    assert p.routed_nics([vm])==[vm]
    start()
    entry=p.newcomers[b['id']]
    entry['mac']=vm
    p.save_enrollment()
    start()
    entry=p.newcomers[b['id']]
    assert beat(1,macs=[nic],repairVirtualUntil=time.time()+100).status_code==403
    entry['repairVirtualUntil']=time.time()-1
    assert beat(1,macs=[nic]).status_code==403
    entry['repairVirtualUntil']=time.time()+1200
    assert beat(1,macs=[nic]).status_code==403
    entry['repairVirtualUntil']=time.time()+300
    assert beat(0,macs=[nic]).status_code==403
    assert beat(1,macs=[nic],version='1.4.0').status_code==403
    with patch.object(p,'managed',return_value=True):
        assert beat(1,macs=[nic]).status_code==403
    with patch.dict(p.owners,{nic:a['id']}):
        assert beat(1,macs=[nic]).status_code==403
    p.routers[prefix+'.9']='02:00:00:00:02:09'
    p.neigh=lambda i:{ip:gateway,p.macip:p.trusted,prefix+'.9':p.routers[prefix+'.9']}
    assert request('/agent/desktop',desktop[1],dict(status='controls',version=p.rollout.version,macs=[nic])).status_code==403
    assert beat(1,macs=[macs[0],gateway,vm[:-1]+'2']).status_code==403
    assert c.post('/agent',headers={'X-ClassPower-Identity':tokens[1]},
                  json=dict(macs=[nic],version=p.rollout.version,uptime=50),**another).status_code==403
    with patch.object(p,'save_enrollment',side_effect=OSError('offline')):
        assert beat(1,macs=[nic]).status_code==500
        assert p.newcomers[b['id']]['mac']==vm and p.devices[b['id']]['macs']==[vm]
    assert beat(1,macs=[vm[:-1]+'2',nic]).status_code==200
    assert p.newcomers[b['id']]['mac']==nic and 'repairVirtualUntil' not in p.newcomers[b['id']]
    assert p.devices[b['id']]['macs']==[nic] and p.managed(p.devices[b['id']])
    start()
    assert p.newcomers[b['id']]=={k:(nic if k=='mac' else v) for k,v in entry.items() if k!='repairVirtualUntil'}
    assert beat(1,macs=[spare]).status_code==403 and beat(1,macs=[nic]).status_code==200
    print('PASS: stable adapter preference and one-time authorized NAT adapter correction')
