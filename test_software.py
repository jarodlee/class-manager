"""No real clients, OS inputs or network services are used in these tests."""
import os
import re
import tempfile
from pathlib import Path
from unittest.mock import patch

with tempfile.TemporaryDirectory() as temp:
    os.environ.update(STATE_DIRECTORY=temp,WOL_CONFIG=temp)
    origin = 'https://mobile.example.org'
    (Path(temp)/'mobile.origin').write_text(origin)
    (Path(temp)/'password.hash').write_text('test disabled')
    (Path(temp)/'brand.json').write_text('{"title":"示例平台","owner":"示例学校","email":"it@example.org"}')
    (Path(temp)/'school.png').write_bytes(b'logo')
    import panel as p
    from software import valid_path, Software
    b = p.wechat
    sw = b.software
    admin = p.app.test_client()
    phone = b.app.test_client()
    lan = 'http://'+p.host+':5000'
    tls = 'https://'+p.host+':5443'
    opts = dict(base_url=lan, headers={'Origin':lan,'X-Panel':'1'},environ_base={'REMOTE_ADDR':p.macip})
    mobile = dict(base_url=origin,headers={'Origin':origin,'X-Forwarded-Proto':'https','X-Control':'1'})
    pc = next(d for d in p.devices.values() if d['name']=='A1')
    teacher = next(d for d in p.devices.values() if d['name']=='教师机')
    old = next(d for d in p.devices.values() if d['name']=='A2')
    ip = p.host.rsplit('.',1)[0]+'.11'
    mac = pc['macs'][0]
    p.neigh = lambda i: {ip:mac,p.macip:p.trusted}
    agent = dict(base_url=tls,environ_base={'REMOTE_ADDR':ip})
    def post(op='state', **data):
        return admin.post('/software/api',json=dict(command=op,**data),**opts)
    def mpost(op='software',**data):
        return phone.post('/control',json=dict(op=op,**data),**mobile)
    def beat():
        return admin.post('/agent',json=dict(macs=[mac],uptime=30,version=p.rollout.version),**agent).json
    def poll(**kw):
        data=dict(macs=[mac],version='1.4.0',status='controls')
        return admin.post('/agent/desktop',json={**data,**kw},**agent)
    assert admin.get('/software',**agent).location=='/login'
    assert admin.post('/software/api',json={},**agent).status_code==403
    assert phone.post('/software/api',json={},**mobile).status_code==404
    html=admin.get('/software',**opts).text
    assert '音量控制' in html and '自选多台' in html
    assert '<option value="all">所有电脑</option>' in html
    page = phone.get('/',**mobile).text
    assert 'softwareRole' in page and 'data-cfasync="false"' in page
    for url in ('/', '/teachers', '/ungrouped','/wallpapers','/wechat'):
        html = admin.get(url,**opts).text
        assert 'id="publish"' not in html and '/publish' not in html
        assert '示例平台' in html and '示例学校 版权所有' in html
    for html in (admin.get('/login',**agent).text,admin.get('/software',**opts).text,page):
        assert '<title>示例平台</title>' in html and 'mailto:it@example.org' in html
        assert 'data:image/png;base64,bG9nbw==' in html
    assert 'id="publish"' in page and 'id="publish"' in admin.get('/software',**opts).text
    assert mpost(command='state').status_code==403
    assert mpost(command='publish').status_code==403
    assert admin.post('/publish',json={},**opts).status_code==404
    code = mpost('apply',name='老师').json['code']
    assert mpost(command='state').status_code==403
    def grant(enabled, scope='all'):
        text=admin.get('/wechat',**opts).text
        rev=re.search('data-revision="([0-9a-f]+)"',text)[1]
        return admin.post('/wechat/access',json=dict(name='老师',code=code,rights=list(p.wechat.mobile.rights),
            revision=rev,scope=scope,superadmin=enabled),**opts).status_code
    assert grant(True,'students')==400
    assert grant(False)==200
    assert mpost('view').json['superadmin'] is False
    regular=mpost(command='state',superadmin=True).json
    assert regular['scope']=='all' and not regular['canConfigure'] and regular['updates'] is None
    assert all(set(a)=={'id','name'} for a in regular['apps'])
    assert mpost(command='configure',revision=regular['revision'],superadmin=True).status_code==403
    assert mpost(command='publish',superadmin=True).status_code==403
    assert grant(True)==200 and mpost('view').json['superadmin'] is True
    assert '超级管理员' in admin.get('/wechat',**opts).text
    sw.until.clear()  # Start the handshake test with the previous software view closed.
    with patch('software.timestamp',return_value='2030-01-02 03:03:01'):
        assert not beat()
    def first_pc(state):
        return next(row for row in state['rows'] if row['name']=='A1')
    version=mpost(command='state').json['revision']
    initial=first_pc(post().json)
    assert re.fullmatch(r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}',initial['statusAt'])
    assert initial['statusAt']=='2030-01-02 03:03:01' and initial['statusSource']=='末次心跳'
    assert all(not r['statusAt'] for r in post().json['rows'] if r['name']!='A1')
    assert initial['noteAt']=='' and initial['status']=='正在连接桌面'
    assert beat()['action']=='desktop'
    assert poll(version='1.3.0').status_code==403 and poll(macs=[]).status_code==403
    with patch('software.timestamp',return_value='2030-01-02 03:04:05'):
        assert poll().json['mac']==mac
    old['beat']=p.now()
    p.rollout.record(old)['version']='1.3.0'
    teacher['beat']=p.now()
    p.rollout.record(teacher)['version']=p.rollout.version
    state=post().json
    assert first_pc(state)['statusAt']=='2030-01-02 03:04:05'
    assert first_pc(state)['status']=='桌面在线'
    key=next(d['key'] for d in state['rows'] if d['name']=='A1')
    keys=sorted(d['key'] for d in state['rows'] if d['ready'])
    assert len(keys)==2 and key in keys
    with patch('software.timestamp',return_value='2030-01-02 03:04:06'):
        assert post('state',focus=key).status_code==200 and poll().json['wait']<250
    assert post('key',target='all',value='left').status_code==409
    assert post('key',target='all',targets=keys,value='left').status_code==409
    assert post('key',target='custom',targets=keys,value='left').status_code==409
    assert post('key',target='custom',targets=[key,key],value='left').status_code==409
    assert post('volume',target='custom',targets=['missing'],value='50').status_code==409
    assert post('volume',target='custom',targets=[],value='50').status_code==400
    assert post('volume',target='teachers',targets=keys,value='50').status_code==409
    assert not sw.queues[pc['id']] and not sw.queues[teacher['id']]
    with patch('software.timestamp',return_value='2030-01-02 03:04:06'):
        assert post('volume',target=key,value='50').json['count']==1
    waiting=first_pc(post().json)
    assert '等待接收' in waiting['note'] and waiting['noteAt']=='2030-01-02 03:04:06'
    with patch('software.timestamp',return_value='2030-01-02 03:04:06'):
        job=poll().json
    assert first_pc(post().json)['noteSource']=='下发'
    assert job['value']=='50'
    with patch('software.timestamp',return_value='2030-01-02 03:04:07'):
        poll(ack=job['id'],result='ok')
    for view in (post().json,mpost(command='state').json):
        row=first_pc(view)
        assert waiting['statusAt']=='2030-01-02 03:04:06' and waiting['noteSource']=='提交'
        assert row['statusAt']=='2030-01-02 03:04:07' and row['statusSource']=='桌面通信'
        assert row['noteSource']=='回执'
        assert '已执行' in row['note'] and row['noteAt']=='2030-01-02 03:04:07'
    with patch('software.timestamp',return_value='2030-01-02 03:04:09'):
        poll()
    row=first_pc(post().json)
    assert row['statusAt'].endswith('04:09') and row['noteAt'].endswith('04:07')
    with patch.object(p,'now',return_value=p.now()+26):
        offline=first_pc(post().json)
        assert offline['status']=='客户端离线' and offline['statusSource']=='末次心跳'
        assert offline['statusAt']==pc['beatAt'] and offline['noteAt']==row['noteAt']
    assert post('volume',target=key,value='100').status_code==200
    older=poll().json
    assert post('volume',target=key,value='mute').status_code==200
    newer=poll(ack=older['id'],result='ok').json
    row=first_pc(post().json)
    assert '静音' in row['note'] and row['noteSource']=='下发'
    poll(ack=newer['id'],result='ok')
    print('PASS: heartbeat, desktop and command event times on LAN and mobile')
    assert post('volume',target='students',targets=[key],value='mute').json['count']==1
    job=poll().json
    poll(ack=job['id'],result='ok')
    assert not sw.queues[teacher['id']]
    sw.live[teacher['id']]=p.now()
    for kind,scope,value in [('key','custom','left'),('key','all','down'),('volume','custom','50')]:
        assert post(kind,target=scope,targets=keys,value=value).json['count']==2
        job=poll().json
        assert job['value']==value
        poll(ack=job['id'],result='ok')
        other=sw.queues[teacher['id']].pop()
        assert other['kind']==kind and other['value']==value
    assert post('key',target='students',targets=[key],value='right').json['count']==1
    job=poll().json
    assert not sw.queues[teacher['id']]
    poll(ack=job['id'],result='ok')
    assert mpost(command='volume',target='custom',targets=keys,value='50').status_code==409
    assert post('key',target=key,value='enter').status_code==400
    for direction in ('left','right','up','down'):
        assert post('key',target=key,value=direction).json['count']==1
        command=poll().json
        assert command['value']==direction and command['kind']=='key'
        assert 'id' not in poll().json
        poll(ack=command['id'],result='ok')
        assert post().json['done']==1
    assert post('key',target=key,value='up').status_code==200
    with patch.object(p,'now',return_value=p.now()+3):
        assert 'id' not in poll().json
    assert post().json['failed']
    assert first_pc(post().json)['noteSource']=='到期'
    assert post('launch',target=key,value='unknown',revision=version).status_code==400
    assert post('launch',target=key,value='paint',revision=version,path='ignored').status_code==200
    paint=poll().json
    assert paint['value']=='paint' and not paint['path']
    poll(ack=paint['id'],result='ok')
    for invalid in ('bad',r'C:\Foo\a.bat',r'D:\Apps\..\a.exe',r'\\file\dir\a.exe',
                    r'D:\Apps\test.exe /x',r'C:\Windows\cmd.exe',r'C:\Tools\cmd.exe'):
        assert not valid_path(invalid)
        assert post('configure',revision=version,name='应用',path=invalid).status_code==400
    path=r'D:\教学软件\打字通.exe'
    assert mpost(command='configure',revision=version,name='教学软件',path=path).status_code==200
    assert len(Software(b).catalog)==4
    apps=post().json
    item=next(a for a in apps['apps'] if a['path']==path)
    assert post('launch',target=key,value=item['id'],revision=version).status_code==409
    assert post('launch',target='students',value=item['id'],revision=apps['revision'],targets=[key]).json['count']==1
    start=poll().json
    assert start['path']==path
    with patch('software.timestamp',return_value='2030-01-02 03:05:00'):
        poll(ack=start['id'],result='missing')
    assert first_pc(post().json)['noteAt']=='2030-01-02 03:05:00'
    assert '未找到软件' in post().json['failed'][0]
    assert post('configure',revision=apps['revision'],remove=True,app=item['id']).status_code==200
    assert len(Software(b).catalog)==3
    assert post('volume',value='mute',target='all',targets=[key]).status_code==409
    assert post('volume',value='75',target='all',targets=keys).status_code==400
    for level in ('mute','50','100'):
        assert post('volume',value=level,target='all',targets=keys).json['count']==2
        job=poll().json
        assert job['value']==level and job['kind']=='volume'
        poll(ack=job['id'],result='ok')
        assert post().json['done']==1
        with p.app.test_request_context():
            teacher_mac=teacher['macs'][0]
            task=sw.poll(teacher,dict(version=p.rollout.version),teacher_mac).json
            assert task['value']==level and task['kind']=='volume'
            sw.poll(teacher,dict(version=p.rollout.version,ack=task['id'],result='ok'),teacher_mac)
        assert post().json['done']==2
    assert not sw.queues[old['id']]
    lanplan=post().json['updates']['groups']['teachers']
    updates=mpost(command='state').json['updates']
    assert updates['version']==p.rollout.version
    body=dict(command='publish',group='teachers',version=updates['version'])
    assert mpost(**body,token=lanplan['token']).status_code==409
    assert mpost(command='publish',group='custom').status_code==400
    assert mpost(command='publish',group='all').status_code==409
    all_plan=updates['groups']['all']
    assert all_plan['count']==sum(updates['groups'][g]['count'] for g in ('students','teachers','ungrouped'))
    assert mpost(command='publish',group='all',version=updates['version'],token=updates['groups']['teachers']['token']).status_code==409
    plan=updates['groups']['teachers']
    assert plan['count']>0
    body['token']=plan['token']
    assert mpost(**{**body,'version':'0.0.0'}).status_code==409
    assert mpost(**body).json['count']==plan['count']
    assert mpost(**body).status_code==409
    assert not p.rollout.record(old).get('target')
    assert mpost(command='publish',group='all',version=updates['version'],token=all_plan['token']).status_code==409
    current=mpost(command='state').json['updates']['groups']
    assert current['teachers']['count']==0
    all_body=dict(command='publish',group='all',version=updates['version'],token=current['all']['token'])
    assert mpost(**all_body).json['count']==current['all']['count']>0
    assert p.rollout.record(old).get('target')==updates['version']
    assert not p.rollout.record(pc).get('target')
    assert mpost(**all_body).status_code==409
    report=mpost(command='state').json['updates']
    assert report['limit']==4 and report['groups']['all']['count']==0
    stats=report['groups']['all']['progress']
    assert sum(stats.values())==sum(not d['disabled'] for d in p.devices.values())
    assert stats['offline'] and stats['queued'] and stats['current']
    for d in p.devices.values():
        if not d['disabled']:
            d['beat']=p.now()
            sw.live[d['id']]=p.now()
            p.rollout.record(d).update(version='1.4.0',target=None)
    roster=sorted(r['key'] for r in mpost(command='state').json['rows'] if r['connected'])
    assert len(roster)>=50
    assert mpost(command='key',target='all',value='up',targets=roster).json['count']==len(roster)
    assert mpost(command='volume',target='custom',value='50',targets=roster[:2]).json['count']==2
    mkey=next(r['key'] for r in mpost(command='state').json['rows'] if r['name']=='A1')
    assert mpost(command='key',target=mkey,value='down').status_code==200
    assert grant(False)==200 and 'id' not in poll().json
    assert not any(job for queue in sw.queues.values() for job in queue if job['kind']=='key')
    assert mpost(**all_body).status_code==403
    regular=mpost(command='state').json
    assert regular['total']==0 and regular['updates'] is None
    assert mpost(**body).status_code==403
    assert not any(d['job'] for d in p.devices.values())
    tkey=next(r['key'] for r in regular['rows'] if r['name']=='教师机')
    assert grant(False,'students')==200
    sw.until.clear()
    scoped=mpost(command='state',scope='all',superadmin=True,focus=tkey).json
    assert scoped['scope']=='students' and {r['group'] for r in scoped['rows']}=={'students'}
    assert teacher['id'] not in sw.until and pc['id'] in sw.until
    assert mpost(command='volume',target=tkey,value='50').status_code==403
    assert mpost(command='volume',target=mkey,targets=[mkey,tkey],value='50').status_code==400
    assert mpost(command='volume',target='teachers',targets=[tkey],value='50').status_code==403
    assert mpost(command='volume',target='all',targets=[mkey],value='50').status_code==403
    assert mpost(command='volume',target='custom',targets=sorted([mkey,tkey]),value='50').status_code==409
    assert not sw.queues[pc['id']] and not sw.queues[teacher['id']]
    student_keys=sorted(r['key'] for r in scoped['rows'] if r['ready'])
    assert mpost(command='volume',target='students',targets=student_keys,value='50').json['count']==len(student_keys)
    assert not sw.queues[teacher['id']]
    with patch.dict(p.profiles,{pc['id']:dict(group='teachers')}):
        assert 'id' not in poll().json
        moved=mpost(command='state').json
        assert moved['total']==len(student_keys)-1 and not moved['failed']
        assert mpost(command='key',target=mkey,value='up').status_code==403
    assert grant(False,pc['id'])==200
    single=mpost(command='state').json
    assert single['scope']=='single' and [r['key'] for r in single['rows']]==[mkey]
    for target in ('custom','all','students'):
        assert mpost(command='volume',target=target,targets=[mkey],value='100').status_code==403
    assert mpost(command='launch',target=mkey,value='paint',revision=single['revision'],path='ignored').json['count']==1
    cmd=poll().json
    assert cmd['value']=='paint' and not cmd['path']
    poll(ack=cmd['id'],result='ok')
    assert mpost(command='key',target=mkey,value='up').json['count']==1
    sw.queues[pc['id']][0]['valid_until']=0
    assert 'id' not in poll().json
    assert mpost(command='volume',target=mkey,value='mute').json['count']==1
    assert mpost('leave').status_code==200 and 'id' not in poll().json
    assert mpost(command='state').status_code==403
    print('PASS: scoped software, hidden paths, mixed targets, single device, moves, grant expiry and revocation')
    print('PASS: branding, update authorization, group isolation, stale version, replay, software roles, allowlist, desktop handshake, single/group/custom/all controls, fleet updates, expiry, revocation')
