"""Offline, synthetic WeChat traffic. Never send packets or touch real state."""
import base64
import hashlib
import itertools
import json
import os
import re
import secrets
import tempfile
import time
from pathlib import Path
from xml.etree import ElementTree as ET

with tempfile.TemporaryDirectory() as tmp:
    os.environ['STATE_DIRECTORY'] = tmp
    import panel as p
    import wechat_bridge as wx

    bridge = p.wechat
    bridge.config = Path(tmp)/'test.json'
    web, callback = p.app.test_client(), bridge.app.test_client()
    lan = 'http://'+p.host+':5000'
    admin = dict(base_url=lan, environ_base={'REMOTE_ADDR': p.macip},
                 headers={'Origin': lan, 'X-Panel':'1'})
    p.neigh = lambda ip: {p.macip:p.trusted}
    wakes = []
    p.wake = lambda d: wakes.append(d['name'])
    assert callback.get(wx.PATH).status_code == 503
    for path in ('/wechat', '/action', '/state', '/agent', '/wechat/access', '/'):
        assert callback.get(path).status_code == 404
    assert web.get('/wechat', base_url='https://'+p.host+':5443').location == '/login'
    assert web.post('/wechat/access', json={}, base_url=lan).status_code == 403
    assert '等待公众号配置' in web.get('/wechat', **admin).text
    cfg = dict(appid='wx'+secrets.token_hex(8),token=secrets.token_hex(16),
               encoding_aes_key=base64.b64encode(os.urandom(32)).decode()[:-1])
    bridge.config.write_text(json.dumps(cfg))
    account = bridge.account()
    stamp = str(int(time.time()))
    def signature(*parts):
        return hashlib.sha1(''.join(sorted([cfg['token'],*parts])).encode()).hexdigest()
    q = dict(timestamp=stamp, nonce='1234', echostr='sample', signature=signature(stamp,'1234'))
    assert callback.get(wx.PATH, query_string=q).text == 'sample'
    assert callback.get(wx.PATH, query_string=dict(q,nonce='9876')).status_code == 403
    assert callback.post(wx.PATH, query_string=q, data='<xml/>').status_code == 403
    seq = itertools.count(100)
    def send(text, sender='teacher-a', mid=None, mode='', event=None):
        msg = wx.encode(dict(FromUserName=sender,ToUserName='gh_example',CreateTime=stamp,
                             MsgType='event' if event else 'text', Event=event or '',
                             Content=text,MsgId=mid or next(seq)))
        other = wx.Account(dict(cfg, appid='wx'+secrets.token_hex(8)))
        value = (other if mode=='appid' else account).seal(msg)
        ts = str(int(stamp)-200) if mode=='expired' else stamp
        query = dict(timestamp=ts,nonce='456',encrypt_type='aes',
                     msg_signature=signature(ts,'456',value) if mode!='sig' else 'invalid')
        body = wx.encode(dict(Encrypt=value))
        if mode=='entity':
            body = b'<!DOCTYPE xml>'+body
        response = callback.post(wx.PATH, query_string=query, data=body)
        if mode:
            assert response.status_code == 403
            return
        assert response.status_code == 200
        if response.text == 'success':
            return ''
        node = ET.fromstring(response.data)
        value = node.findtext('Encrypt')
        assert node.findtext('MsgSignature') == signature(node.findtext('TimeStamp'),node.findtext('Nonce'),value)
        reply = ET.fromstring(account.unseal(value))
        assert reply.findtext('ToUserName') == sender
        return reply.findtext('Content')
    for mode in ('sig','expired','appid','entity'):
        send('申请授权 攻击',mode=mode)
    assert not send('普通消息')
    assert '尚未授权' in send('开机 A1') and not wakes
    code = re.search('[0-9]{8}',send('申请授权 <老师>'))[0]
    def revision():
        html = web.get('/wechat', **admin).text
        assert code not in html and cfg['token'] not in html and '<老师>' not in html
        return re.search('data-revision="([a-f0-9]+)"', html)[1]
    def save(**args):
        data = dict(name='老师', revision=revision(), scope='students',rights=list(wx.RIGHTS),code=code)
        return web.post('/wechat/access',json={**data, **args},**admin).status_code
    assert save(code='0') == 403 and save(scope='all') == 400 and save(rights=['update']) == 400
    old = revision()
    assert save(rights=['status']) == 200
    assert save(revision=old) == 409
    assert '在线' in send('电脑状态') and '没有' in send('开机 A1')
    assert save()==200 and '学生电脑' in send('我的权限')
    assert '核对' in send('开机 教师机')
    assert '已提交' in send('开机 A1',mid='42') and wakes==['A1']
    a,b = [next(d for d in p.devices.values() if d['name']==name) for name in ('A1','A2')]
    a['job']=None
    assert not send('开机 A1',mid='42') and wakes==['A1']
    def confirm(text):
        return re.search('确认 [0-9]{6}',send(text))[0]
    assert confirm('全部开机') and wakes==['A1']
    assert '取消' in send('取消')
    a['beat']=p.now()
    msg=confirm('学生电脑关机')
    assert '尚未授权' in send(msg,'teacher-b') and not a['job']
    b['beat']=p.now()
    assert '变化' in send(msg) and not a['job']
    msg=confirm('A1重启')
    assert '已提交' in send(msg) and a['job']['action']=='restart'
    assert '无效' in send(msg)
    a['job']=None
    msg=confirm('A1关机')
    next(iter(bridge.pending.values()))['expiry']=0
    assert '超时' in send(msg) and not a['job']
    assert save(scope=a['id'])==200 and '核对' in send('关机 A2')
    assert '已提交' in send(confirm('全部关机')) and a['job']['action']=='shutdown' and not b['job']
    a['job']=None
    msg=confirm('关机 A1')
    assert save(remove=True)==200 and '尚未授权' in send(msg) and not a['job']
    code=re.search('[0-9]{8}',send('申请授权'))[0]
    assert save()==200
    assert not send('',event='unsubscribe') and '尚未授权' in send('我的权限')
    print('PASS: encrypted WeChat requests, isolation, approval, scopes, replay, confirmation, revocation')
