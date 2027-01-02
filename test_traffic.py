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
    other=p.app.test_client()
    with other.session_transaction(base_url=tls) as s:s['auth']=True
    assert other.get('/traffic',base_url=tls).status_code==403
    assert other.get('/traffic/data?site=web',base_url=tls).status_code==403
    assert 'href="/traffic"' not in other.get('/',base_url=tls).text
    assert read('?site=web').status_code==404
    assert read('?site=bad').status_code==400
    import web_log,secrets
    token=secrets.token_hex(32)
    (root/'web-log.token').write_text(token)
    log.enable_web(root/'web-log.token')
    def ingest(events,secret=token):
        return admin.post('/traffic/ingest',base_url=tls,json=events,
                          headers={'Origin':tls,'X-Panel':'1','X-Web-Log':secret},
                          environ_base={'REMOTE_ADDR':p.macip}).status_code
    assert ingest([],secret='wrong')==403
    assert admin.post('/traffic/ingest',json=[],**opts).status_code==403
    stamp=time.strftime('%d/%b/%Y:%H:%M:%S +0000',time.gmtime())
    line=f'203.0.113.23 - - [{stamp}] "GET /blog/PRIVATE.html?q=PRIVATE HTTP/2" 200 39 "https://example.org/PRIVATE" "Firefox/20 PRIVATE" rt=0.019'
    file=root/'access.log'
    cursor=root/'offset.json'
    file.write_text(line+'\n'+line)
    sent=[]
    cfg=dict(log=str(file),site='example.invalid')
    def send(cfg,events):
        sent.extend(events)
        assert ingest(events)==204
    web_log.follow(cfg,cursor,send,once=True)
    assert len(sent)==1 and 'PRIVATE' not in str(sent)
    assert ingest(sent)==204 and ingest([['malformed']])==400
    with file.open('a') as f:f.write('\n')
    web_log.follow(cfg,cursor,send,once=True)
    assert len(sent)==2
    file.rename(root/'old')
    file.write_text(line.replace('200 39','404 39')+'\n')
    web_log.follow(cfg,cursor,send,once=True)
    assert len(sent)==3
    web=read('?site=web').json
    assert web['summary']['requests']==3 and web['summary']['pages']['blog']['hits']==2
    assert web['summary']['pages']['blog']['referrer']==[dict(label='example.org',hits=2)]
    assert web['rows'][0]['ms']==19 and web['lastSync'] and 'PRIVATE' not in str(web)
    assert read('?site=web&filter=errors').json['rows'][0]['status']==404
    assert '203.0.113.23' not in read().text
    log.cached.clear()
    print('PASS: independent Nginx reports, local superadmin, upload token, rotation, replay, sanitization')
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
    assert data['summary']['pages']['home']['hits']==1
    assert data['summary']['pages']['home']['referrer']==[dict(label='直接或未提供',hits=1)]
    assert len(read('?filter=pages').json['rows'])==1
    assert any(r['route']=='/.env' and r['errors']==1 for r in data['summary']['paths'])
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
    assert phone.post('/traffic/ingest',base_url=origin,headers=headers,json=[]).status_code==404
    code=call('apply',name='PRIVATE').json['code']
    def grant(enabled):
        revision=re.search('data-revision="([a-f0-9]+)"',admin.get('/wechat',**opts).text)[1]
        assert admin.post('/wechat/access',json=dict(name='管理员甲',scope='all',
            rights=list(b.mobile.rights),code=code,revision=revision,superadmin=enabled),**opts).status_code==200
    assert call('traffic').status_code==403
    grant(False)
    assert call('traffic',superadmin=True).status_code==403
    assert call('traffic',site='web',superadmin=True).status_code==403
    grant(True)
    assert call('traffic',site='web').json['summary']['requests']==3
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
    headers.update({'User-Agent':'Chrome/115 MicroMessenger/8 PRIVATE',
                    'Referer':'https://News.Example.org:444/PRIVATE?q=PRIVATE#PRIVATE'})
    assert phone.get('/?PRIVATE',base_url=origin,headers=headers).status_code==200
    assert phone.head('/',base_url=origin,headers=headers).status_code==200
    assert call('view',entered=True).status_code==200
    assert call('view',entered=False).status_code==200
    assert call('software',command='state',entered=True).status_code==200
    assert call('software',command='state').status_code==200
    assert call('traffic',entered=True).status_code==200
    assert call('traffic').status_code==200
    assert call('traffic',entered=True,window='invalid').status_code==400
    assert call('view',entered='true').status_code==200
    log.cached.clear()
    page_data=read('?filter=pages').json
    pages=page_data['summary']['pages']
    assert {k:v['hits'] for k,v in pages.items()}==dict(home=4,power=1,software=1,traffic=1)
    assert pages['home']['sources']==2 and len(page_data['rows'])==7
    assert dict(label='news.example.org',hits=1) in pages['home']['referrer']
    assert pages['power']['browser']==[dict(label='微信',hits=1)]
    assert pages['software']['country']==[dict(label='CN',hits=1)]
    assert not pages['traffic']['addresses'][0]['ip'] and 'referrer' not in pages['traffic']
    assert 'PRIVATE' not in read().text
    assert traffic.referring_site(origin+'/secret',log.site)=='站内跳转'
    for value in ('https://user:PRIVATE@example.org/','https://[','file:///PRIVATE','http://192.0.2.1'):
        assert traffic.referring_site(value,log.site)=='其他或无效来源'
    with closing(log.connect()) as db:
        assert all('PRIVATE' not in str(tuple(r)) for r in db.execute('SELECT * FROM events'))
    grant(False)
    assert call('traffic',entered=True).status_code==403
    assert len(read('?filter=pages').json['rows'])==7
    print('PASS: page views, authenticated tab changes, polling exclusion, sanitized source dimensions')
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
        db.execute('DROP INDEX traffic_pages')
        for field in ('page','referrer','browser'):
            db.execute('ALTER TABLE events DROP COLUMN '+field)
    restored=traffic.Traffic(root, origin)
    with closing(restored.connect()) as db:
        pages=restored.summarize(db,'24h',int(time.time()))['pages']
        assert set(pages)=={'home'} and pages['home']['hits']==5
        assert pages['home']['referrer']==[dict(label='',hits=5)]
    assert all(not r['ip'] for r in read().json['rows'])
    assert restored.salt==log.salt
    with closing(log.connect()) as db, db:
        with patch.object(traffic,'LIMIT',10):
            log.clean(db,int(time.time()))
            assert db.execute('SELECT count(*) FROM events').fetchone()[0]==10
        log.clean(db,int(time.time())+traffic.WEEK+1)
        assert not db.execute('SELECT count(*) FROM events').fetchone()[0]
    print('PASS: origin analytics, denied paths, unattributed IPs, migration, summary, roles, retention, failure isolation')
