"""Exercise release activation against synthetic devices only."""
import importlib
import os
import tempfile
import time
from unittest.mock import patch

with tempfile.TemporaryDirectory() as folder:
    os.environ.update(STATE_DIRECTORY=folder, WOL_AUTO_PUBLISH='0')
    import rollout as r
    devices={k:dict(id=k,disabled=k=='disabled',job=None) for k in (
        'student','teacher','ungrouped','disabled','legacy','current','newer',
        'failed','installing','expired','pending','aborted')}
    def row(k):return r.record(devices[k])
    def beat(k,v):return r.heartbeat(devices[k],{'version':v},k,k)
    r.auto_publish(devices)
    assert not r.file.exists()
    os.environ['WOL_AUTO_PUBLISH']='1'
    importlib.reload(r)
    with patch.object(r,'verify',return_value={}):
        try:r.auto_publish(devices)
        except ValueError:pass
        else:raise AssertionError('changed release accepted')
    assert not r.file.exists()
    for k,v in [('legacy','legacy'),('current',r.version),('newer','99.0.0'),('student','1.2.0')]:
        row(k)['version']=v
    row('failed').update(target=r.version,status='安装任务启动失败')
    row('pending').update(target='1.2.0',status='等待接入')
    for k in ('installing','expired','aborted'):
        row(k).update(version='1.2.0',target='1.3.0',ticket=k,start=time.time(),status='安装中')
    r.auto_publish(devices)
    importlib.reload(r)
    for k in ('legacy','current','newer','disabled'):
        assert not row(k).get('target')
    for k in ('student','teacher','ungrouped','pending'):
        assert row(k)['target']==r.version and row(k)['status']=='等待接入'
    assert row('failed')['status']=='安装任务启动失败'
    assert row('installing')['ticket']=='installing'
    r.packages['1.3.0']=({},None)
    assert not beat('installing','1.3.0')
    assert beat('installing','1.3.0')['release']==r.release
    row('expired')['start']-=r.INSTALL_WINDOW+1
    assert beat('expired','1.2.0')['release']==r.release
    assert not r.heartbeat(devices['aborted'],dict(version='1.2.0',ack='aborted',result='launch'),'x','y')
    assert row('aborted')['target']==r.version and 'ticket' not in row('aborted')
    assert not beat('teacher',r.version)
    assert not beat('ungrouped',None)
    assert 'target' not in row('ungrouped')
    assert r.state['auto_version']==r.version
    before=r.file.read_bytes()
    with patch.object(r,'save',side_effect=AssertionError('duplicate publish')):
        r.auto_publish(devices)
        with patch.object(r,'version','1.2.0'):r.auto_publish(devices)
    assert before==r.file.read_bytes()
    with patch.object(r,'version','2.0.0'),patch.object(r,'release',{'version':'2.0.0'}):
        with patch.object(r,'verify',return_value=r.release):r.auto_publish(devices)
        assert row('failed')['target']=='2.0.0' and row('teacher')['target']=='2.0.0'
        assert row('installing')['next_target']=='2.0.0'
    print('PASS: automatic full rollout once per newer verified version, deferred jobs, rollback, scope and restart')
