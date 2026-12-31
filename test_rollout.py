import tempfile,os,hashlib,importlib
with tempfile.TemporaryDirectory() as tmp:
    os.environ['STATE_DIRECTORY']=tmp
    import panel as p,rollout as r
    c=p.app.test_client()
    key=next(iter(p.devices))
    d=p.devices[key]
    ip='192.0.2.11'
    mac=d['macs'][0]
    p.neigh=lambda i:{ip:mac,p.macip:p.trusted}
    base='http://192.0.2.5:5000'
    url='https://192.0.2.5:5443'
    opts=dict(base_url=base,environ_base={'REMOTE_ADDR':p.macip})
    agent=dict(base_url=url,environ_base={'REMOTE_ADDR':ip})
    # Local repair is a separate, version-bound manual download, not an update job.
    from pathlib import Path
    from unittest.mock import patch
    with patch.object(p.app,'root_path',tmp):
        assert c.get('/fix',**agent).status_code==404
        Path(tmp,'ClassPowerRepair-0.0.1.exe').write_bytes(b'old')
        assert c.get('/fix',**agent).status_code==404
        Path(tmp,f'ClassPowerRepair-{r.version}.exe').write_bytes(b'repair')
        redirected=c.get('/fix',base_url=base,environ_base={'REMOTE_ADDR':ip})
        assert redirected.status_code==302 and redirected.location==url+'/fix'
        assert c.get('/fix',**agent).data==b'repair'
        assert c.get('/fix',**opts).data==b'repair'
        assert c.get('/fix',base_url=url,environ_base={'REMOTE_ADDR':'203.0.113.1'}).status_code==403
        assert c.post('/fix',**agent).status_code!=200
        assert not r.records
    print('PASS: LAN repair download, version isolation, redirection and empty queue')
    def beat(v=None,**kwargs):
        a=c.post('/agent',json=dict(macs=[mac],uptime=200,version=v,**kwargs),**agent)
        assert a.status_code==200
        return a.json
    def publish(group='students'):
        headers={'X-Panel':'1','Origin':base}
        plan=c.post('/software/api',headers=headers,json={'command':'state'},**opts).json['updates']['groups'][group]
        a=c.post('/software/api',headers=headers,json=dict(command='publish',version=r.version,group=group,token=plan['token']),**opts)
        assert a.status_code==200
        return a.json['count']
    assert c.post('/publish',json={},**agent).status_code==403
    assert c.post('/publish',json={},**opts).status_code==403
    assert c.get('/',**opts).status_code==200
    migration=object.__new__(p.MigrationTLS)
    migration.by_ip={ip:[key]}
    migration.cutover=r.number('1.5.5')
    assert not migration.use_legacy(ip)
    r.record(d)['version']='1.5.4'
    assert migration.use_legacy(ip) and not migration.use_legacy('192.0.2.12')
    r.record(d)['version']='1.5.5'
    assert not migration.use_legacy(ip)
    from unittest.mock import Mock
    import ssl
    peer=Mock()
    peer.getpeername.return_value=(ip,443)
    migration.retry_peers={ip}
    migration.retry_after={}
    migration.legacy=Mock()
    exc=ssl.SSLError('certificate rejected')
    exc.reason='SSLV3_ALERT_BAD_CERTIFICATE'
    with patch.object(p.BuiltinSSLAdapter,'wrap',side_effect=exc) as normal:
        assert migration.wrap(peer)==(None,{})
        migration.wrap(peer)
        migration.legacy.wrap.assert_called_once_with(peer)
        assert normal.call_count==1
        peer.getpeername.return_value=('192.0.2.12',443)
        try:migration.wrap(peer)
        except ssl.SSLError:pass
        else:raise AssertionError('unlisted peer changed TLS contexts')
    r.record(d).clear()
    assert not beat(schoolTrust='installed') and r.record(d)['schoolTrust']=='installed'
    pol=dict(cycle=5,repair='repaired',firefox='set',edge='conflict',chrome='set',firefoxHome='set')
    with patch('rollout.time.time',return_value=1700000000):
        assert not beat(schoolTrust='installed',schoolPolicy=pol)
    assert r.record(d)['repairedAt']==1700000000 and r.record(d)['schoolPolicy']['edge']=='conflict'
    assert not beat(schoolTrust='installed',schoolPolicy=pol)
    assert r.record(d)['policyAt']==1700000000
    assert not beat(schoolTrust='installed',schoolPolicy=dict(pol,cycle=6,repair='ok'))
    assert r.record(d)['repairedAt']==1700000000 and r.record(d)['policyAt']!=1700000000
    assert not beat(schoolTrust='installed',schoolPolicy=dict(pol,chrome='invalid'))
    assert 'schoolPolicy' not in r.record(d)
    assert not beat(schoolTrust='missing') and r.record(d)['schoolTrust']=='missing'
    assert not beat(schoolTrust='unknown') and 'schoolTrust' not in r.record(d)
    assert not beat()
    assert publish()==49
    assert not beat('1.1.98')
    assert publish()==1
    assert publish()==0
    importlib.reload(r)
    resp=beat('1.1.98')
    assert resp['action']=='update' and r.busy(d)
    assert not beat('1.1.98')
    assert c.get('/agent/package',**agent).status_code==403
    token={'X-Update-ID':resp['id']}
    package=c.get('/agent/package',headers=token,**agent)
    assert hashlib.sha256(package.data).hexdigest()==r.release['sha256']
    beat('1.1.98',ack=resp['id'],result='integrity')
    assert '失败' in r.status(d) and not r.busy(d)
    assert publish()==1
    resp=beat('1.1.98')
    assert c.get('/agent/package',headers=token,**agent).status_code==403
    assert beat(r.version).get("action")=="desktop"  # Software tab is active after upgrade.
    assert r.status(d)=='已是最新' and not r.busy(d)
    assert publish()==0
    assert not beat('9.9.9')
    assert publish()==0
    assert len(c.get('/state',**opts).json['rows'])==50
    print('PASS: authentication, legacy, offline queue, replay, download, failure, retry, versions')

    teachers=c.get('/state?group=teachers',**opts).json['rows']
    assert {x['name'] for x in teachers}=={'教师机','口语测试电脑-1','口语测试电脑-2'}
    assert all(not r.record(x).get('target') for x in teachers)
    assert c.get('/teachers',**opts).status_code==200
    assert c.get('/teachers',**agent).location=='/login'
    headers={'Origin':base,'X-Panel':'1'}
    assert publish('teachers')==3
    assert c.post('/action',headers=headers,json={'group':'students','action':'wake','id':teachers[0]['id']},**opts).status_code==400
    def batch(group):
        return c.post('/action',headers=headers,json={'group':group,'action':'wake','id':'all'},**opts)
    assert batch('all').status_code==400
    assert batch(None).status_code==400
    sent=[]
    p.wake=lambda x:sent.append(x['name'])
    d['beat']=-1000
    assert batch('students').json['count']==50
    assert not set(sent).intersection(x['name'] for x in teachers)
    sent.clear()
    assert batch('teachers').json['count']==3
    assert set(sent)==set(x['name'] for x in teachers)
    print('PASS: teacher login, counts, separate updates and wake, invalid and mixed scopes')

    # New releases must preserve both older pending jobs and visible failures.
    from unittest.mock import patch
    with tempfile.TemporaryDirectory() as archive_test:
        import json
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        here=Path.cwd()
        try:
            os.chdir(archive_test)
            signer=Ed25519PrivateKey.generate()
            Path('release.pub').write_text(signer.public_key().public_bytes_raw().hex())
            for folder,v in [('.', '1.5.3'),('previous','1.5.2'),('previous/1.5.1','1.5.1')]:
                directory=Path(folder)
                directory.mkdir(exist_ok=True)
                payload=v.encode()
                sha=hashlib.sha256(payload).hexdigest()
                signature=signer.sign(f'ClassPower/windows-amd64/{v}/{sha}'.encode()).hex()
                (directory/'ClassPowerSetup.exe').write_bytes(payload)
                (directory/'release.json').write_text(json.dumps(dict(version=v,sha256=sha,signature=signature)))
            with patch.dict(os.environ,STATE_DIRECTORY=archive_test):
                importlib.reload(r)
                assert set(r.packages)=={'1.5.1','1.5.2','1.5.3'}
                dev=dict(id='test',job=None)
                r.record(dev).update(version='1.5.0',target='1.5.2',status='安装任务启动失败')
                assert not r.heartbeat(dev,dict(version='1.5.0'),mac,ip)
                assert r.status(dev)=='1.5.2 · 安装任务启动失败'
                r.record(dev).update(target='1.5.1',status='等待接入')
                job=r.heartbeat(dev,dict(version='1.5.0'),mac,ip)
                assert job['release']['version']=='1.5.1' and r.packages['1.5.1'][1].read_bytes()==b'1.5.1'
        finally:
            os.chdir(here)
            importlib.reload(r)
    print('PASS: preserve two signed earlier targets and visible update errors')
