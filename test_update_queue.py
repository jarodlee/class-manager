"""Simulate approved rollouts with synchronized agents and lost responses. No network."""
import importlib
import os
import tempfile
from types import SimpleNamespace

with tempfile.TemporaryDirectory() as tmp:
    os.environ['STATE_DIRECTORY']=tmp
    import rollout as r

    count=50
    devices={str(i):dict(id=str(i),disabled=False,job=None) for i in range(count)}
    now=2000000000
    def clock():
        r.time=SimpleNamespace(time=lambda:now)
    clock()

    def beat(i,version='1.2.0',**fields):
        return r.heartbeat(devices[str(i)],dict(version=version,**fields),str(i),'host'+str(i))

    def get(i,token):
        return r.authorize(devices[str(i)],'host'+str(i),str(i),token)

    assert r.publish(devices)==count
    replies={i:beat(i) for i in range(count)}
    assert sum(bool(v) for v in replies.values())==r.MAX_DOWNLOADS==4
    assert r.publish(devices)==0
    assert r.status(devices['4'],True)=='排队中'
    token=replies[0]['id']
    assert not beat(0)
    assert not get(1,token)
    assert get(1,replies[1]['id']) and not get(1,replies[1]['id'])
    now+=16
    importlib.reload(r)
    clock()
    assert not beat(4) and not beat(1)
    assert beat(0)['id']==token
    assert get(0,token) and not get(0,token)
    assert beat(2)==replies[2]
    now+=16
    assert not beat(0) and not beat(2)
    assert not beat(0,r.version) and not r.busy(devices['0'])
    assert beat(4)['action']=='update'
    now+=17
    assert beat(5)['action']=='update'
    assert not get(2,replies[2]['id']) and not beat(2)
    assert '未请求' in r.status(devices['2'])
    assert r.busy(devices['1'])
    assert not beat(1,ack=replies[1]['id'],result='installing')
    assert r.status(devices['1'])=='安装中'
    now+=250
    assert not beat(1) and '未确认' in r.status(devices['1'])
    assert beat(6)['action']=='update'
    print('PASS: bounded reservations, same-ticket recovery, restart, timeouts and no repeat install')

    r.records.clear()
    assert r.publish(devices)==count
    missed=set()
    fetched=set()
    for cycle in range(32):
        active=0
        for i in range(count):
            reply=beat(i,r.version if i in fetched else '1.2.0')
            if reply:
                assert i not in fetched
                if i<8 and i not in missed:
                    missed.add(i)
                    continue
                assert get(i,reply['id'])
                fetched.add(i)
                active+=1
        assert active<=r.MAX_DOWNLOADS
        now+=8
    assert len(missed)==8 and len(fetched)==count
    assert all(r.status(d)=='已是最新' for d in devices.values())
    print('PASS: 50 synchronized agents, eight dropped first replies, 50 single downloads')
