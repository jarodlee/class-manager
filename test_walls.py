import io,os,tempfile,hashlib,importlib
from PIL import Image
with tempfile.TemporaryDirectory() as tmp:
 os.environ['STATE_DIRECTORY']=tmp
 import panel as p, walls as w
 c=p.app.test_client()
 ip='192.0.2.11'
 d=next(iter(p.devices.values()))
 m=d['macs'][0]
 p.neigh=lambda ip_:{ip:m,p.macip:p.trusted}
 url='http://192.0.2.5:5000'
 opts=dict(base_url=url,environ_base={'REMOTE_ADDR':p.macip},headers={'Origin':url,'X-Panel':'1'})
 agent=dict(base_url='https://192.0.2.5:5443',environ_base={'REMOTE_ADDR':ip})
 def check(status='check',id=''):
  return c.post('/agent/desktop',json=dict(status=status,id=id,macs=[m]),**agent)
 def beat(v):
  return c.post('/agent',json=dict(macs=[m],version=v,uptime=700),**agent).json
 def assign(target='all',group='students'):
  return c.post('/walls/send',json=dict(group=group,target=target,key=key),**opts)
 def upload(col):
  buf=io.BytesIO()
  Image.new('RGB',(1920,1080),col).save(buf,'PNG')
  return c.post('/walls/upload?name=wall.png',data=buf.getvalue(),**opts).json['key']
 assert c.get('/walls',**agent).status_code==401
 assert c.post('/walls/upload',data=b'notimage',**opts).status_code==422
 assert c.post('/agent/desktop',json=dict(macs=[]),**agent).status_code==403
 assert check().status_code==204
 key=upload('navy')
 assert upload('navy')==key and len(c.get('/walls',**opts).json['items'])==1
 assert c.get('/walls/image/'+key,**agent).status_code==401
 assert c.get('/walls/image/'+key+'?small=1',**opts).mimetype=='image/jpeg'
 assert assign(d['id'],'teachers').status_code==400
 assert assign().json['count']==50
 assert not any(w.report(t) for t in p.group_devices('teachers').values())
 assert c.post('/walls/delete/'+key,json={},**opts).status_code==409
 assert not beat('1.2.2') and w.report(d)['status']=='需升级客户端'
 importlib.reload(w)
 a=beat('1.3.0')
 assert a['action']=='desktop' and not beat('1.3.0')
 response=check()
 assert hashlib.sha256(response.data).hexdigest()==key==response.headers['X-Wall-SHA256']
 assert response.headers['X-Wall-ID']==a['id']
 assert check('applied',a['id']).status_code==204
 assert w.report(d)['status']=='已应用'
 assert check('check',a['id']).status_code==204
 assert assign(d['id']).json['count']==1
 assert check('setting',a['id']).status_code==409
 assert check('setting',beat('1.3.0')['id']).status_code==204
 assert '失败' in w.report(d)['status']
 assert assign(group='teachers').json['count']==3
 assert c.post('/walls/delete/'+upload('green'),json={},**opts).status_code==200
 print('PASS: image validation, preview, deduplication, auth, groups, single, legacy, persistence, hash, confirmation, failure, deletion')
