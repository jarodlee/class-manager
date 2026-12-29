import os,tempfile,io,importlib,json
from pathlib import Path
from PIL import Image
with tempfile.TemporaryDirectory() as tmp:
 os.environ['STATE_DIRECTORY']=tmp
 root=Path(tmp)/'walls'
 root.mkdir()
 (root/'catalog.json').write_text(json.dumps({'images':{'existing':dict(key='existing',name='old.jpg',width=100,height=100)},'jobs':{}}))
 import panel as p,walls as w
 def reset():
    global c
    p.neigh=lambda i:{ip:mac,p.macip:p.trusted}
    c=p.app.test_client()
 url='http://192.0.2.5:5000'
 opts=dict(base_url=url,environ_base={'REMOTE_ADDR':p.macip},headers={'Origin':url,'X-Panel':'1'})
 ip='192.0.2.223'
 mac='02:01:02:03:04:05'
 agent=dict(base_url='https://192.0.2.5:5443',environ_base={'REMOTE_ADDR':ip})
 def beat(m):
    return c.post('/agent',json=dict(macs=[m],version='1.3.0',uptime=300),**agent)
 def group(g='ungrouped'):
    return c.get('/state?group='+g,**opts).json['rows']
 def upload(color):
    im=io.BytesIO()
    Image.new('RGB',(320,180),color).save(im,'PNG')
    return c.post('/walls/upload?name=sample.png',data=im.getvalue(),**opts).json
 reset()
 assert c.get('/wallpapers',**agent).location=='/login'
 assert c.get('/ungrouped',**agent).location=='/login'
 for path in p.pages:
    response=c.get(path,**opts)
    assert response.status_code==200
    html=response.get_data(as_text=True)
    assert ('id="wallsearch"' in html)==(path=='/wallpapers')
    assert ('id="wallnumber"' in html)==(path not in ('/wallpapers','/wechat','/software','/traffic'))
 assert not group()
 assert beat('aa:bb:cc:dd:ee:ff').status_code==403 and not group()
 assert beat(mac).status_code==200 and beat(mac).status_code==200 and len(group())==1
 device=group()[0]
 assert device['enrolled'] and device['ip']==ip and len(group('teachers'))==3 and len(group('students'))==50
 assert w.images['existing']['number']=='001'
 red=upload('red')
 assert red['number']=='002' and upload('red')==red
 assert c.post('/walls/delete/'+red['key'],json={},**opts).status_code==200
 importlib.reload(w);importlib.reload(p);reset()
 assert len(group())==1
 blue=upload('blue')
 assert blue['number']=='003'
 job=dict(group='ungrouped',target='all',key=blue['key'],number='002')
 assert c.post('/walls/send',json=job,**opts).status_code==409
 job.update(number='003')
 assert c.post('/walls/send',json=job,**opts).json['count']==1
 assert group()[0]['wall']['number']=='003'
 assert not any(d['wall'] for d in group('teachers')+group('students'))
 edit={'id':device['id'],'from':'ungrouped','group':'teachers','name':'测试机'}
 assert c.post('/enrollment',json=edit,**opts).status_code==200
 importlib.reload(p);reset()
 assert beat(mac).status_code==200 and not group() and len(group('teachers'))==4
 assert next(x for x in group('teachers') if x['id']==device['id'])['name']=='测试机'
 print('PASS: migration, numbering, duplicate, deletion, grouped dispatch, verified registration, moving and restart')
