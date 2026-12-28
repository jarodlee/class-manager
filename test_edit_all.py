import os,tempfile,importlib
with tempfile.TemporaryDirectory() as tmp:
 os.environ['STATE_DIRECTORY']=tmp
 import panel as p
 def reset():
    global c
    p.neigh=lambda ip:{p.macip:p.trusted}
    c=p.app.test_client()
 reset()
 url='http://192.0.2.5:5000'
 opts=dict(base_url=url,environ_base={'REMOTE_ADDR':p.macip},headers={'Origin':url,'X-Panel':'1'})
 def edit(k,g,dest,name,old):
    return c.post('/enrollment',json=dict(id=k,group=dest,name=name,previous=old,**{'from':g}),**opts).status_code
 orig={k:(d['name'],p.membership(d),d['macs'],p.hints.get(k)) for k,d in p.devices.items()}
 p.enroll('192.0.2.223','02:aa:bb:cc:dd:ee','1.3.0')
 new='02aabbccddee'
 assert edit(new,'ungrouped','teachers','新登记',p.devices[new]['name'])==200
 for i,(k,(name,g,_,_)) in enumerate(orig.items()):
    assert edit(k,g,'ungrouped','改名'+str(i),name)==200
    assert edit(k,g,'students','过期','旧名')==409
 importlib.reload(p);reset()
 assert len(p.group_devices('ungrouped'))==len(orig)
 assert p.devices[new]['name']=='新登记' and p.membership(p.devices[new])=='teachers'
 for i,(k,(name,g,macs,hint)) in enumerate(orig.items()):
    d=p.devices[k]
    assert d['name']=='改名'+str(i) and d['macs']==macs and p.hints.get(k)==hint
    assert all(p.owners[m]==k for m in macs)
    assert edit(k,'ungrouped',g,'新登记',d['name'])==409
    assert edit(k,'ungrouped',g,name,d['name'])==200
 importlib.reload(p)
 assert all(p.membership(p.devices[k])==g and p.devices[k]['name']==n for k,(n,g,_,_) in orig.items())
 print('PASS',len(orig),'original plus one new; rename, move, restart, duplicate, stale, restore and MAC/IP retention')
