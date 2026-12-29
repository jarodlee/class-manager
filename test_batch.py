import os,tempfile,contextlib,io
with tempfile.TemporaryDirectory() as tmp:
 os.environ['STATE_DIRECTORY']=tmp
 import panel as p
 c=p.app.test_client()
 p.neigh=lambda ip:{p.macip:p.trusted}
 p.wake=lambda d: (_ for _ in ()).throw(AssertionError('unexpected wake'))
 url='http://192.0.2.5:5000'
 opts=dict(base_url=url,environ_base={'REMOTE_ADDR':p.macip},headers={'Origin':url,'X-Panel':'1'})
 for path in p.pages:
    html=c.get(path,**opts).get_data(as_text=True)
    for button in ['shutdownAll','restartAll']:
        assert (('id="'+button+'"') in html)==(path not in ('/wallpapers','/wechat','/software','/traffic'))
 p.enroll('192.0.2.222','02:00:00:00:11:22','1.3.0')
 def submit(group,action,targets):
    return c.post('/action',json=dict(id='all',group=group,action=action,targets=targets),**opts)
 with contextlib.redirect_stdout(io.StringIO()):
    for group in ['students','teachers','ungrouped']:
        for action in ['shutdown','restart']:
            for d in p.devices.values():d.update(job=None,beat=p.now(),disabled=False)
            rows=list(p.group_devices(group).values())
            if len(rows)>4:
                rows[-1]['disabled']=True
                rows[-2]['beat']=-1000
                rows[-3]['job']=dict(action='shutdown',start=p.now())
                rows=rows[:-3]
            ids=sorted(d['id'] for d in rows)
            assert submit(group,action,None).status_code==409
            assert submit(group,action,ids+['other']).status_code==409
            assert all(not d['job'] for d in rows)
            assert submit(group,action,ids).json['count']==len(ids)
            assert all(d['job']['action']==action for d in rows)
            assert not any(d['job'] for d in p.devices.values() if p.membership(d)!=group)
            assert submit(group,action,ids).status_code==409
 print('PASS: isolated simulated batches, exclusions, stale confirmation, duplicate and cross-group protection')
