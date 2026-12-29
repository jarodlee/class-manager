"""Synthetic desktop and browser requests. No actual screenshot or command is issued."""
import base64
import hashlib
import io
import os
import re
import secrets
import tempfile
from pathlib import Path
from unittest.mock import patch
from PIL import Image

with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(STATE_DIRECTORY=tmp, WOL_CONFIG=tmp)
    origin='https://mobile.example.org'
    (Path(tmp)/'mobile.origin').write_text(origin)
    (Path(tmp)/'password.hash').write_text('test disabled')
    import panel as p
    from cards import Cards
    from wechat_bridge import RIGHTS
    d=next(x for x in p.devices.values() if x['name']=='A1')
    key,mac=d['id'],d['macs'][0]
    lan,tls='http://'+p.host+':5000','https://'+p.host+':5443'
    ip=p.host.rsplit('.',1)[0]+'.11'
    p.neigh=lambda i:{ip:mac,p.macip:p.trusted}
    panel=p.app.test_client()
    phone=p.wechat.app.test_client()
    opts=dict(base_url=lan,headers={'Origin':lan,'X-Panel':'1'},environ_base={'REMOTE_ADDR':p.macip})
    agent=dict(base_url=tls,environ_base={'REMOTE_ADDR':ip})
    token=secrets.token_hex(32)
    proof=hashlib.sha256(('desktop:'+token).encode()).hexdigest()
    header='X-ClassPower-Identity'
    def mobile(op,**data):
        return phone.post('/control',base_url=origin,headers={'Origin':origin,'X-Forwarded-Proto':'https',
            'X-Control':'1'},json=dict(op=op,**data))
    def command(op,device=key):
        return panel.post('/software/api',json=dict(command=op,key=device),**opts)
    def beat(rates=None,version='1.5.0'):
        return panel.post('/agent',json=dict(macs=[mac],uptime=15,version=version,rates=rates),
                          headers={header:token},**agent).json
    def desktop(status='controls',cred=proof,**data):
        return panel.post('/agent/desktop',json=dict(macs=[mac],version='1.5.0',status=status,**data),
                          headers={header:cred},**agent)
    def begin():
        d['shot_after']=0
        assert command('shot').status_code==200
        assert p.cards.pending[key]['operator']=='内网管理员'
        assert command('shot').status_code==409
        assert desktop(cred='0'*64).status_code==403
        job=desktop().json
        assert job['kind']=='snapshot' and desktop().status_code==204
        return job['id']
    def jpeg(color):
        buf=io.BytesIO()
        Image.new('RGB',(960,540),color).save(buf,'JPEG')
        return base64.b64encode(buf.getvalue()).decode()

    assert 'deviceCard' in panel.get('/',**opts).text
    assert command('shot','all').status_code==404
    assert command('shot').status_code==409
    beat([True,1],'1.4.1')
    assert p.cards.metadata(d,False)=={'rates':None} and command('shot').status_code==409
    beat([0,987])
    info=next(r for r in panel.get('/state',**opts).json['rows'] if r['id']==key)
    assert info['rates']==[0,987] and info['shot']['enabled']
    assert desktop('snapshot',id='bad').status_code==409
    assert command('shot').status_code==200 and beat()['action']=='desktop'
    job=desktop().json['id']
    assert desktop('snapshot',id=job,result='cancelled').status_code==200
    assert command('thumbnail').status_code==404 and command('shot').status_code==409
    job=begin()
    assert desktop('snapshot',id='bad',result='ok').status_code==409
    assert desktop('snapshot',id=job,result='ok',jpeg=jpeg('white')).status_code==200
    assert desktop('snapshot',id=job,result='ok').status_code==409
    path=p.cards.path(d)
    previous=path.read_bytes()
    revision=path.stat().st_mtime_ns
    assert desktop('snapshot',id=job,result='ok',jpeg=jpeg('white')).status_code==200
    assert desktop('snapshot',id=job,result='ok',jpeg=jpeg('red')).status_code==409
    assert path.stat().st_mtime_ns==revision
    im=Image.open(io.BytesIO(previous))
    assert im.getpixel((1,1))[0]<80 and im.getpixel((400,100))[0]>220
    assert im.getpixel((958,538))[0]>220 and im.getpixel((1,538))[0]<80
    assert im.getpixel((958,1))[0]<80
    assert p.cards.metadata(d,True)['shot']['time']
    thumb=command('thumbnail').json
    assert Image.open(io.BytesIO(base64.b64decode(thumb['jpeg']))).width==420
    for result in ['cancelled','unavailable','ok']:
        job=begin()
        assert desktop('snapshot',id=job,result=result,jpeg='bad').status_code==(400 if result=='ok' else 200)
        assert path.read_bytes()==previous
    job=begin()
    with patch.object(p,'now',return_value=p.now()+17):
        assert p.cards.metadata(d,True)['shot']['status']=='等待截图上传'
    with patch.object(p,'now',return_value=p.now()+36):
        d['beat']=p.now()
        assert desktop('snapshot',id=job,result='ok',jpeg=jpeg('red')).status_code==409
    assert d['shot_status']=='截图上传超时'
    beat()
    assert path.read_bytes()==previous
    job=begin()
    assert desktop('snapshot',id=job,result='ok',jpeg=jpeg('blue')).status_code==200
    assert previous!=path.read_bytes() and list(path.parent.iterdir())==[path]
    p.cards=Cards(p)
    d['beat']=-1000
    assert p.cards.metadata(d,True)['rates'] is None
    assert base64.b64decode(command('picture').json['jpeg'])==path.read_bytes()

    code=mobile('apply',name='老师').json['code']
    def grant(flag):
        rev=re.search('data-revision="([0-9a-f]+)"',panel.get('/wechat',**opts).text)[1]
        assert panel.post('/wechat/access',json=dict(name='老师',code=code,rights=list(RIGHTS),
            revision=rev,scope='all',superadmin=flag),**opts).status_code==200
    grant(False)
    row=next(x for x in mobile('view').json['rows'] if x['name']=='A1')
    assert 'shot' not in row
    for op in ('shot','thumbnail','picture','shotPlan','shotGroup'):
        assert mobile(op,key=row['key']).status_code==403
    grant(True)
    assert mobile('picture',key=key).status_code==404
    assert mobile('picture',key=row['key']).status_code==200
    beat()
    d['shot_after']=0
    assert mobile('shot',key=row['key']).status_code==200
    job=desktop().json['id']
    grant(False)
    assert desktop('snapshot',id=job,result='ok',jpeg=jpeg('red')).status_code==409
    print('PASS: rates, single-device screenshot, expiry, cancellation, overwrite, restart, role revocation')

    grant(True)
    beat()
    d['shot_after']=0
    other=next(x for x in p.devices.values() if x['name']=='A2')
    other.update(beat=p.now(),proof=secrets.token_hex(32))
    p.rollout.record(other)['version']='1.5.0'
    def plan():
        return mobile('shotPlan',group='students').json
    def confirm(ticket,group='students'):
        return mobile('shotGroup',group=group,ticket=ticket,operator='forged')
    assert mobile('shotPlan',group='invalid').status_code==400
    assert mobile('shotPlan',group='students',network='').status_code==400
    assert not mobile('shotPlan',group='ungrouped').json['ticket']
    assert mobile('shotPlan',group='all').json['names']==['A1','A2']
    preview=plan()
    assert preview['names']==['A1','A2'] and not p.cards.pending
    assert confirm(preview['ticket'],'all').status_code==409
    before=plan()['ticket']
    other['beat']=-1000
    assert confirm(before).status_code==409 and not p.cards.pending
    other['beat']=p.now()
    ticket=plan()['ticket']
    with patch.object(p,'now',return_value=p.now()+61):
        assert confirm(ticket).status_code==409
    ticket=plan()['ticket']
    assert panel.post('/software/api',json=dict(command='shotGroup',group='students',
                      ticket=ticket),**opts).status_code==409
    assert confirm(ticket).json==dict(count=2)
    assert confirm(ticket).status_code==409
    assert set(p.cards.pending)=={key,other['id']}
    assert all(task['operator']=='老师' for task in p.cards.pending.values())
    assert len(set(task['id'] for task in p.cards.pending.values()))==2
    job=desktop().json['id']
    from cards import add_marks
    for width,height in ((1280,720),(320,640),(64,64)):
        sample=Image.new('RGB',(width,height),'white')
        add_marks(sample,'管理员姓名'*4,0,'电脑名称'*5+' · '+ip)
        top=sample.crop((0,0,width,1))
        white=(255,255,255)
        assert top.getpixel((0,0))!=white and top.getpixel((width-1,0))!=white
        assert any(top.crop((x,0,x+8,1)).getcolors()==[(8,white)] for x in range(width-7))
        assert sample.getpixel((0,height-1))!=white and sample.getpixel((width-1,height-1))==white
        assert sample.crop((0,height//2,width,height//2+1)).getcolors()==[(width,white)]
    print('PASS: three corner marks stay separate and leave the tray clear')
    with patch('cards.add_marks',wraps=add_marks) as marks:
        assert desktop('snapshot',id=job,result='ok',operator='forged',localIP='10.1.2.3',jpeg=jpeg('white')).status_code==200
        assert marks.call_args.args[1]=='老师' and marks.call_args.args[3]=='A1 · '+ip
    assert set(p.cards.pending)=={other['id']}
    grant(False)
    assert not p.cards.pending
    print('PASS: group screenshot plans, roles, revalidation, replay, per-device tickets and marks')

    beat()
    p.cards.enqueue(d,'test','test',group=True)
    p.cards.dispatched.clear()
    p.cards.dispatched.extend([p.now()]*4)
    reply=desktop().json
    assert 'id' not in reply and 500<=reply['wait']<1000
    assert p.cards.metadata(d,True)['shot']['status']=='截图排队中'
    with patch.object(p,'now',return_value=p.now()+1.5):
        job=desktop().json['id']
    previous=path.read_bytes()
    prepare=p.cards.prepare
    def revoke_while_saving(*args):
        assert not p.lock._is_owned()
        preview=prepare(*args)
        with p.lock:
            p.cards.revoke('test')
        return preview
    with patch.object(p.cards,'prepare',revoke_while_saving):
        assert desktop('snapshot',id=job,result='ok',jpeg=jpeg('red')).status_code==409
    assert path.read_bytes()==previous and list(path.parent.iterdir())==[path]
    print('PASS: paced handoff, duplicate acknowledgement and revocation while encoding')

    r=p.rollout
    prior=dict(r.release,version='1.4.1')
    with patch.dict(r.packages,{'1.4.1':(prior,Path('ClassPowerSetup.exe'))}):
        r.record(d).update(target='1.4.1',status='等待接入')
        ticket=beat(version='1.3.0')
        assert ticket['release']==prior
        assert panel.get('/agent/package',headers={'X-Update-ID':ticket['id']},**agent).status_code==200
        assert not beat(version='1.4.1') and not r.busy(d) and not r.record(d).get('target')
    print('PASS: preserve queued previous version without automatic migration')
