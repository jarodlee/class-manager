"""Synthetic end-to-end pairing with isolated server state and no network sends."""
import json
import os
import re
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

with tempfile.TemporaryDirectory() as temp:
    os.environ.update(WOL_CONFIG=temp, STATE_DIRECTORY=temp)
    base = 'https://control.example.org'
    (Path(temp)/'mobile.origin').write_text(base)
    (Path(temp)/'password.hash').write_text('test disabled')
    old = 'https://old.example.org'
    (Path(temp)/'mobile.previous').write_text(old)
    import panel as p

    b = p.wechat
    p.neigh = lambda ip: {p.macip:p.trusted}
    wakes = []
    p.wake = lambda d: wakes.append(d['name'])
    admin = p.app.test_client()
    local = 'http://'+p.host+':5000'
    opts = dict(base_url=local, environ_base={'REMOTE_ADDR':p.macip}, headers={'Origin':local,'X-Panel':'1'})
    browser, other = b.app.test_client(), b.app.test_client()
    headers = {'Origin':base, 'X-Forwarded-Proto':'https', 'X-Control':'1'}
    def call(op, client=browser, **kw):
        return client.post('/control',base_url=base,headers=headers,json=dict(op=op,**kw))
    def home():
        return admin.get('/wechat', **opts).text
    def grant(**kwargs):
        page = home()
        revision = re.search('data-revision="([a-f0-9]+)"', page)[1]
        assert code not in page
        data = dict(revision=revision, name='测试老师', code=code, scope='students',rights=['status','wake'])
        return admin.post('/wechat/access',json={**data,**kwargs},**opts).status_code

    for path in ('/state','/wechat','/class-manager/wechat','/action','/agent','/client','/fix'):
        assert browser.get(path,base_url=base,headers=headers).status_code == 404
    assert browser.get('/',base_url=base).status_code == 404
    moved = browser.get('/?ignored=1',base_url=old,headers=headers)
    assert moved.status_code==302 and moved.location==base+'/' and 'Set-Cookie' not in moved.headers
    assert browser.post('/control',base_url=old,headers=headers,json={'op':'apply'}).status_code==410
    assert browser.get('/',base_url='https://unknown.example.org',headers=headers).status_code==404
    web = browser.get('/',base_url=base,headers=headers)
    assert web.status_code==200 and "nonce-" in web.headers['Content-Security-Policy']
    # Keep the nonce-bearing script intact when Cloudflare Rocket Loader is enabled.
    nonce = re.search(r"script-src 'nonce-([a-f0-9]+)'", web.headers['Content-Security-Policy'])[1]
    assert f'<script data-cfasync="false" nonce="{nonce}">' in web.text
    assert '获取申请编号' in web.text and '微信内网页控制' in home()
    assert browser.post('/control',json={'op':'view'},base_url=base,headers={**headers,'Origin':'https://other.example.org'}).status_code==403
    assert call('view').json=={'state':'new'}
    assert call('apply',name='').status_code==400
    response = call('apply',name='<测试>')
    assert all(key in response.headers['Set-Cookie'] for key in ('Secure','HttpOnly','SameSite=Strict','__Host-'))
    assert 'Max-Age=31622400' in response.headers['Set-Cookie']
    assert '366 天' in web.text and '366 天' in home()
    code = response.json['code']
    assert response.json['state']=='pending' and '<测试>' not in home()
    assert call('view').json['code']==code and call('view', other).json=={'state':'new'}
    assert call('prepare',key='all',action='wake').status_code==403
    assert grant(code='0')==403 and grant()==200
    v = call('view')
    assert v.json['state']=='ready' and all(x not in v.text for x in ['教师机','macs','"ip"'])
    a = next(d for d in p.devices.values() if d['name']=='A1')
    assert a['id'] not in v.text
    key = next(d['key'] for d in v.json['rows'] if d['name']=='A1')
    assert call('prepare',key=key,action='restart').status_code==403
    assert call('prepare',key=a['id'],action='wake').status_code==403
    ticket = call('prepare',key=key,action='wake').json['ticket']
    assert call('confirm',other,ticket=ticket).status_code==403 and not wakes
    assert call('confirm',ticket=ticket).json['count']==1 and wakes==['A1']
    assert call('confirm',ticket=ticket).status_code==409
    a.update(job=None,beat=p.now())
    assert grant(rights=['shutdown','restart'])==200
    assert 'online' not in call('view').text
    ticket = call('prepare',key='all',action='shutdown').json['ticket']
    second = next(d for d in p.devices.values() if d['name']=='A2')
    second['beat']=p.now()
    assert call('confirm',ticket=ticket).status_code==409 and not a['job']
    # Full browser access is opt-in and never inferred from a client-supplied target.
    assert call('prepare',key='teachers',action='shutdown').status_code==403
    assert grant(scope='all',rights=['status'])==200
    assert 'value="all" selected' in home()
    assert call('prepare',key='all',action='wake').status_code==403
    assert grant(scope='all',rights=['status','wake','shutdown','restart'])==200
    p.enroll('192.0.2.222','02:00:00:00:11:22','1.3.0')
    view = call('view').json
    assert view['scope']=='全部电脑' and view['grouped']
    assert set(view['groups'])=={'students','teachers','ungrouped'}
    assert len(view['rows'])==sum(not d['disabled'] for d in p.devices.values())
    assert set(row['group'] for row in view['rows'])==set(view['groups'])
    assert call('prepare',key='bogus',action='restart').status_code==403
    teacher = next(d for d in p.group_devices('teachers').values() if not d['disabled'])
    teacher['beat']=p.now()
    new = p.devices['020000001122']
    new['beat']=p.now()
    newrow=next(device for device in view['rows'] if device['name']==new['name'])
    change=dict(key=newrow['key'],previous=newrow['name'],name='教研室',group='teachers',**{'from':'ungrouped'})
    def edit(**overrides):
        return call('editDevice',**{**change,**overrides})
    assert '改名与分组' in web.text
    assert edit(superadmin=True).status_code==403
    assert grant(scope='all',rights=['status','wake','shutdown','restart'],superadmin=True)==200
    assert all('version' not in r and 'update' not in r for r in view['rows'])
    record=p.rollout.record(a)
    saved=record.copy()
    record.update(version='1.4.1',target=p.rollout.version,status='安装任务启动失败')
    info=next(r for r in call('view').json['rows'] if r['key']==key)
    assert (info['version'],info['update'])==('1.4.1','安装任务启动失败')
    assert 'deviceStatus' in web.text and '更新异常' in web.text
    record.clear()
    record.update(saved)
    assert call('editDevice',other,**change).status_code==403
    assert edit(key=new['id']).status_code==404 and edit(key='all').status_code==404
    assert edit(name=' ').status_code==400 and edit(name='a1').status_code==409
    assert edit(group='all').status_code==400 and edit(previous='过期').status_code==409
    assert edit(**{'from':'students'}).status_code==409
    with patch.object(p.rollout,'busy',return_value=True):
        assert edit().status_code==409
    assert p.membership(new)=='ungrouped' and new['name']==newrow['name']
    result=edit(id=a['id'])
    assert result.json==dict(ok=True,name='教研室',group='teachers') and a['name']=='A1'
    assert edit().status_code==409
    assert any(d['name']=='教研室' for d in admin.get('/state?group=teachers',**opts).json['rows'])
    assert not any(d['key']==newrow['key'] and d['group']=='ungrouped' for d in call('view').json['rows'])
    with b.connect() as db:
        assert '教研室（教师电脑）' in db.execute('SELECT detail FROM audit ORDER BY rowid DESC LIMIT 1').fetchone()[0]
    def assign(mode,old):
        return edit(previous='教研室',screenMode=mode,previousScreenMode=old,**{'from':'teachers'})
    assert assign('bad','auto').status_code==400
    assert assign('north','auto').status_code==200
    assert assign('south','auto').status_code==409
    assert json.loads(p.enrollment.read_text())[new['id']]['screenMode']=='north'
    for view in (call('view'),admin.get('/state?group=teachers',**opts)):
        screen=next(d for d in view.json['rows'] if d['name']=='教研室')
        assert screen['screenMode']==screen['building']=='north'
    assert call('shotPlan',group='teachers',network='screens').json['total']==1
    assert call('shotPlan',group='students',network='screens').status_code==400
    assert edit(previous='教研室',name=newrow['name'],group='ungrouped',**{'from':'teachers'}).status_code==200
    assert p.screen_mode(new)=='auto' and not p.screen_building(new)
    assert edit(key=key,previous='A1',name='一号机',group='students',**{'from':'students'}).status_code==200
    assert edit(key=key,previous='一号机',name='A1',group='students',**{'from':'students'}).status_code==200
    assert grant(scope='all',rights=['status','wake','shutdown','restart'])==200
    assert edit().status_code==403
    assert all('version' not in r and 'update' not in r for r in call('view').json['rows'])
    print('PASS: mobile client status limited to authorized administrators, including downgrade')
    print('PASS: mobile admin device editing, LAN sync, conflict checks, audit, revocation')
    assert call('prepare',key='ungrouped',action='shutdown').json['names']==[new['name']]
    assert call('prepare',key='teachers',action='restart').json['names']==[teacher['name']]
    assert set(call('prepare',key='students',action='shutdown').json['names'])=={'A1','A2'}
    all_batch = call('prepare',key='all',action='shutdown').json
    assert set(all_batch['names'])=={'A1','A2',new['name'],teacher['name']}
    assert not any(d['job'] for d in p.devices.values())
    planned = call('prepare',key='teachers',action='restart').json
    p.newcomers[new['id']]['group']='teachers'
    assert call('confirm',ticket=planned['ticket']).status_code==409
    assert call('view').json['rows'][-1]['group']=='teachers'
    ticket = call('prepare',key='all',action='shutdown').json['ticket']
    assert grant()==200
    assert call('confirm',ticket=ticket).status_code==409
    assert all('group' not in d for d in call('view').json['rows'])
    assert call('prepare',key='teachers',action='wake').status_code==403
    router=p.host.rsplit('.',1)[0]+'.203'
    p.routers[router]='02:00:00:00:02:03'
    entry=dict(routed=True,mac='02:00:00:00:03:73',ip=router,group='teachers',name='路由测试电脑')
    p.newcomers['r-test']=entry
    p.add_device('r-test',entry)
    rename=dict(number='203',name='实验室',previous='')
    assert call('renameRouter',**rename).status_code==403
    assert grant(scope='all',rights=['status','wake','shutdown','restart'],superadmin=True)==200
    routed=next(d for d in call('view').json['rows'] if d['name']==entry['name'])
    move=dict(key=routed['key'],name=entry['name'],previous=entry['name'])
    assert edit(**move,group='ungrouped',**{'from':'teachers'}).status_code==200
    stored=json.loads(p.enrollment.read_text())['r-test']
    assert stored['manual_group'] and stored['group']=='ungrouped' and stored['ip']==router
    assert edit(**move,group='teachers').status_code==200
    assert call('renameRouter',**rename).status_code==200
    assert admin.get('/state?group=teachers',**opts).json['routerNames']=={'203':'实验室'}
    assert admin.post('/software/api',json=dict(command='renameRouter',number='203',
                      previous='实验室',name='美术室'),**opts).status_code==200
    assert call('renameRouter',**rename).status_code==409
    for scope in ('teachers','all'):
        assert grant(scope=scope,rights=['status'])==200
        res=call('view')
        assert res.json['routerNames']=={'203':'美术室'}
        assert call('renameRouter',number='203',previous='美术室',name='更改').status_code==403
        assert res.json['teacherRouters']==['203'] and router not in res.text and entry['mac'] not in res.text
        assert next(r for r in res.json['rows'] if r['name']==entry['name'])['routerNumber']=='203'
    assert grant(scope='students',rights=['status'])==200
    assert call('view').json['routerNames']=={} and '美术室' not in call('view').text
    print('PASS: LAN/mobile router aliases, superadmin checks and scoped visibility')
    assert call('view').json['teacherRouters'] is None and entry['name'] not in call('view').text
    assert grant(scope=a['id'],rights=['restart'])==200
    assert call('prepare',key='all',action='restart').status_code==403
    ticket = call('prepare',key=key,action='restart').json['ticket']
    assert call('cancel').status_code==200 and call('confirm',ticket=ticket).status_code==409
    ticket = call('prepare',key=key,action='restart').json['ticket']
    assert grant(remove=True)==200
    assert call('confirm',ticket=ticket).status_code==403 and call('view').json=={'state':'new'}
    code=call('apply',name='测试').json['code']
    assert grant()==200
    with b.connect() as db:
        start = db.execute('SELECT changed FROM users').fetchone()[0]
    expiry = start + 366*86400
    with patch('time.time', return_value=expiry-1):
        assert call('view').json['state']=='ready'
        assert grant(rights=['status'])==200
    with patch('time.time', return_value=expiry):
        assert 'data-revision=' not in home()
        assert call('view').json=={'state':'new'}
    assert call('apply',name='待审核').status_code==200
    with patch('time.time', return_value=time.time()+86401):
        assert call('view').json=={'state':'new'}
    assert call('apply',name='测试').status_code==200
    assert call('leave').status_code==200 and call('view').json=={'state':'new'}
    assert not any(d['job'] for d in p.devices.values())
    print('PASS: mobile pairing, privacy, origin, cookies, target binding, replay, permissions, expiry and revocation')
