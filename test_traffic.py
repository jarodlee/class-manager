"""Only Flask test clients, synthetic identities and disposable databases."""
import os
import re
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(WOL_CONFIG=tmp, STATE_DIRECTORY=tmp)
    root = Path(tmp)
    origin = 'https://mobile.example.org'
    (root/'mobile.origin').write_text(origin)
    (root/'mobile.previous').write_text('https://old.example.org')
    (root/'password.hash').write_text('test disabled')
    import panel as p
    import traffic
    b = p.wechat
    log = b.mobile.traffic
    p.neigh = lambda ip: {p.macip:p.trusted}
    admin, phone = p.app.test_client(), b.app.test_client()
    local = 'http://'+p.host+':5000'
    tls = 'https://'+p.host+':5443'
    opts = dict(base_url=local, headers={'Origin':local,'X-Panel':'1'},environ_base={'REMOTE_ADDR':p.macip})
    headers = {'Origin':origin,'X-Forwarded-Proto':'https','X-Control':'1',
               'CF-Connecting-IP':'203.0.113.54','CF-IPCountry':'CN'}
    def call(op, **args):
        return phone.post('/control',base_url=origin,headers=headers,json=dict(op=op,**args))
    def read(query=''):
        return admin.get('/traffic/data'+query,**opts)
    assert admin.get('/traffic',base_url=tls).location=='/login'
    assert admin.get('/traffic/data',base_url=tls).status_code==401
    assert '实时访问日志' in admin.get('/traffic',**opts).text
    assert phone.get('/',base_url='https://old.example.org',headers=headers).status_code==302
    assert phone.get('/',base_url=origin,headers=headers).status_code==200
    assert phone.get('/traffic/data',base_url=origin,headers=headers).status_code==404
    assert phone.get('/.env?password=PRIVATE',base_url=origin,headers=headers).status_code==404
    assert phone.get('/PRIVATE/resource',base_url=origin,headers=headers).status_code==404
    assert call('traffic').status_code==403
    assert call('view',password='PRIVATE').status_code==200
    assert phone.post('/control',base_url=origin,headers=headers,data='PRIVATE',content_type='application/json').status_code==400
    assert phone.post('/control',base_url=origin,headers=headers,json={'v':'x'*3000}).status_code==413
    data=read().json
    assert data['summary']['requests']==8 and data['summary']['polls']==1
    assert data['summary']['denied']==1 and data['summary']['sources']==1
    assert data['summary']['review']==6
    assert sum(x[1] for x in data['summary']['series'])==8
    assert all(r['masked']=='203.0.113.*' and r['country']=='CN' for r in data['rows'])
    assert 'PRIVATE' not in read().text
    assert all(row['ip']=='203.0.113.54' and not row['actor'] for row in data['rows'])
    assert data['summary']['top'][0]['ip']=='203.0.113.54'
    assert len(read('?filter=important').json['rows'])==7
    assert len(read('?filter=errors').json['rows'])==6
    assert any(r['reason']=='疑似探测' for r in read('?filter=review').json['rows'])
    assert len(read('?window=7d').json['summary']['series'])==28
    assert read('?filter=bad').status_code==400
    code=call('apply',name='PRIVATE').json['code']
    def grant(enabled):
        revision=re.search('data-revision="([a-f0-9]+)"',admin.get('/wechat',**opts).text)[1]
        assert admin.post('/wechat/access',json=dict(name='管理员甲',scope='all',
            rights=list(b.mobile.rights),code=code,revision=revision,superadmin=enabled),**opts).status_code==200
    assert call('traffic').status_code==403
    grant(False)
    assert call('traffic',superadmin=True).status_code==403
    grant(True)
    headers['CF-Connecting-IP']='2001:db8:2::42'
    assert call('view').status_code==200
    before=read().json['rows']
    result=call('traffic')
    assert result.status_code==200 and result.json['rows']==before==read().json['rows']
    assert before[-1]['actor']=='管理员甲' and before[-1]['masked']=='2001:db8:2::/48'
    assert before[-1]['ip']=='' and '2001:db8:2::42' not in result.text
    assert 'PRIVATE' not in result.text and code not in result.text
    assert phone.get('/',base_url=origin,headers=headers).status_code==200
    assert call('traffic').json['rows'][-1]['ip']=='2001:db8:2::42'
    phone.get('/',base_url=origin,headers={**headers,'CF-Connecting-IP':'invalid'})
    assert read().json['rows'][-1]['ip']==''
    assert call('traffic',window=[]).status_code==400
    grant(False)
    assert call('traffic').status_code==403
    # A non-proxy peer must not be able to choose the logged IP.
    phone.get('/',base_url=origin,headers=headers,environ_base={'REMOTE_ADDR':'198.51.100.11'})
    assert read().json['rows'][-1]['ip']=='198.51.100.11'
    for i in range(101):
        call('view')
    rows=read().json['rows']
    assert len(rows)==100 and rows[0]['id']<rows[-1]['id']
    with patch.object(log,'write',side_effect=sqlite3.OperationalError('busy')):
        assert call('view').status_code==200 and log.dropped==1
    with closing(log.connect()) as db, db:
        db.execute('ALTER TABLE events DROP COLUMN visitor_ip')
    restored=traffic.Traffic(root, origin)
    assert all(not r['ip'] for r in read().json['rows'])
    assert restored.salt==log.salt
    with closing(log.connect()) as db, db:
        with patch.object(traffic,'LIMIT',10):
            log.clean(db,int(time.time()))
            assert db.execute('SELECT count(*) FROM events').fetchone()[0]==10
        log.clean(db,int(time.time())+traffic.WEEK+1)
        assert not db.execute('SELECT count(*) FROM events').fetchone()[0]
    print('PASS: origin analytics, denied paths, unattributed IPs, migration, summary, roles, retention, failure isolation')
