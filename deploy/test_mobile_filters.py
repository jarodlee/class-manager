"""Optional browser regression. Requires Flask, Playwright and Chrome. All requests are mocked."""
from pathlib import Path
from playwright.sync_api import sync_playwright
from flask import Flask,render_template_string

P=Path(__file__).resolve().parents[1]
brand=dict(title='示例学校数智终端管理平台',owner='示例学校',email='',logo='')
with Flask(__name__).test_request_context('/'):
 t=(P/'mobile.html').read_text()
 for title in ('software','device-card','traffic'):
  t=t.replace('<!--'+title+'-->',(P/(title.replace('-','_')+'.html')).read_text())
 html=render_template_string(t,nonce='test',brand=brand,copyright_year=lambda:2026,lifetime_days=366,handheld=True)
def device(name,**kw):
 d=dict(name=name,key=name,group='students',managed=True,online=True,busy=False,note='',version='1.5.2',update='已是最新',rates=[1000,5000],shot=dict(enabled=True,status='电脑端可取消'))
 d.update(kw)
 return d
rows=[device('A1'),device('B1',managed=False,online=False,version='',update='未上报版本'),device('C3',version='1.5.0',update='安装任务启动失败'),device('A2',managed=False,version='1.5.0',update='可更新'),device('A3',busy=True,version='1.4.1',update='安装中'),device('A4',online=False,managed=False,version='1.4.1',update='等待接入'),device('教师甲',group='teachers',routed=True,routerNumber='91',version='1.5.0',update='超时，未确认更新'),device('教师乙',group='teachers',routed=True,routerNumber='91'),device('新电脑',group='ungrouped')]
m=dict(state='ready',superadmin=True,rights=['status','wake','restart','shutdown'],scope='全部电脑',name='示例管理员',teacherRouters=['91','92'],routerNames={'91':'美术室'},groups=dict(students='学生电脑',teachers='教师电脑',ungrouped='未分组'),rows=rows,grouped=True,fresh=True)
software=dict(scope='students',canConfigure=False,updates=None,revision='sample',total=0,failed=[],
              apps=[dict(id='paint',name='画图')],rows=[dict(key=d['key'],name=d['name'],group='students',
              ready=True,connected=True,status='桌面在线') for d in rows[:2]])
entries=[]
report=dict(site='classroom.example.invalid',webEnabled=True,since=1234567890,rows=[],summary=dict(
 stamp=1234567990,requests=9,polls=2,sources=2,review=0,denied=0,faults=0,clientErrors=0,redirects=0,
 series=[[1234567890,4,0],[1234567950,5,0]],top=[],paths=[dict(route='/control',method='POST',hits=6,sources=1,errors=0)],
 pages=dict(home=dict(hits=3,sources=2,latest=1234567990,referrer=[dict(label='example.org',hits=3)]),
            power=dict(hits=2,sources=1,latest=1234567990,browser=[dict(label='微信',hits=2)],addresses=[dict(masked='203.0.113.*',hits=2)]))))
def mock(rt):
 if rt.request.url.endswith('/control'):
  data=rt.request.post_data_json
  if data.get('entered'):entries.append(data['op'])
  if data['op']=='traffic':
   assert data['window'] in ('1h','24h','7d') and data['filter'] in ('all','pages')
   if data.get('site')=='web':
    return rt.fulfill(json={**report,'site':'mac-mini','pageNames':{'blog':'博客'},
        'summary':{**report['summary'],'pages':{'blog':dict(hits=3,sources=2,referrer=[dict(label='blog.example.org',hits=3)])}}})
   return rt.fulfill(json=report)
  if rt.request.post_data_json['op']=='software':
   assert rt.request.post_data_json['command']=='state'
   return rt.fulfill(json=software)
  assert rt.request.post_data_json['op']=='view'
  return rt.fulfill(json=m)
 if rt.request.resource_type=='document':return rt.fulfill(content_type='text/html',body=html)
 return rt.abort()
with sync_playwright() as pw:
 b=pw.chromium.launch(headless=True,channel='chrome')
 p=b.new_page(viewport=dict(width=393,height=940),is_mobile=True,has_touch=True)
 errors=[]
 p.on('pageerror',lambda e: errors.append(e))
 p.route('**/*',mock);p.set_default_timeout(3000)
 p.goto('https://classroom.example.invalid/');p.wait_for_selector('#rows article')
 def check(status,expected):
  p.select_option('#deviceStatus',status)
  names=p.locator('article h2').all_text_contents()
  assert names==expected,(status,names,expected)
 def refresh():p.evaluate('refresh()')
 assert entries==['view']
 p.click('#trafficTab');p.wait_for_selector('#trPages button')
 assert 'example.org' in p.inner_text('#trBreakdown')
 p.click('#trPages [data-page=power]')
 assert '微信' in p.inner_text('#trBreakdown')
 p.select_option('#trDimension','addresses')
 assert '203.0.113.*' in p.inner_text('#trBreakdown')
 p.click('#trPages [data-page=software]')
 assert '没有' in p.inner_text('#trBreakdown')
 p.click('#trafficTab');p.select_option('#trRange','7d');p.select_option('#trFilter','pages')
 p.get_by_text('请求路径排行',exact=False).click()
 assert 'POST /control' in p.inner_text('#trPathList')
 p.click('#trSites [data-site=web]');p.wait_for_selector('#trPages [data-page=blog]')
 assert 'blog.example.org' in p.inner_text('#trBreakdown') and '控制首页' not in p.inner_text('#trPages')
 p.select_option('#trDimension','country')
 assert '网络范围' in p.inner_text('#trDimension')
 p.click('#trSites [data-site=panel]');p.wait_for_selector('#trPages [data-page=home]')
 assert '博客' not in p.inner_text('#trPages')
 for w in (320,393,430,1100):
  p.set_viewport_size(dict(width=w,height=900))
  assert p.evaluate('document.documentElement.scrollWidth<=innerWidth'),w
 p.click('#softTab');p.wait_for_selector('[data-app=paint]')
 p.click('#softTab');p.click('#powerTab');p.wait_for_selector('#rows article')
 refresh()
 assert entries==['view','traffic','software','view'],entries
 print('PASS: page sources, filters and tab transitions without duplicate entries')
 p.locator('#groups button').nth(1).click()
 for status,expected in [('live',['A1','C3','A2','A3']),('ready',['A1','C3','A3']),('off',['B1','A4']),('network',['A2']),('busy',['A3']),('missing',['B1']),('current',['A1']),('updating',['A3']),('waiting',['A4']),('upgrade',['C3','A2','A4']),('issue',['C3'])]:
  check(status,expected)
 assert '6 台' in p.locator('#batch .groupShot').text_content()

 for w in (320,360,375,393,430):
  p.set_viewport_size(dict(width=w,height=900))
  assert p.evaluate('document.documentElement.scrollWidth<=innerWidth'),w
 p.fill('#filter','A1');assert not p.locator('article').count()
 p.click('#resetFilter');assert p.locator('article').count()==6
 p.locator('#groups button').nth(2).click()
 p.fill('#filter','美术');check('issue',['教师甲'])
 assert p.locator('.networkTitle').count()==1 and '2 台' in p.locator('.networkTitle .groupShot').text_content()
 refresh();assert p.input_value('#deviceStatus')=='issue' and p.input_value('#filter')=='美术'
 rows[6].update(version='1.5.2',update='已是最新')
 refresh();assert not p.locator('article').count()
 p.locator('#groups button').nth(3).click()
 assert p.input_value('#deviceStatus')=='all' and p.locator('article').count()==1
 rows.extend([device(name,group='teachers',screenMode=mode,building=building,**extra)
              for name,building,mode,extra in [
                ('北2楼大屏10','north','auto',{}),('南3楼大屏1','south','auto',{}),
                ('北2楼大屏2','north','auto',dict(routed=True,routerNumber='91')),
                ('展厅','south','south',{}),('智慧屏','unknown','auto',{})]])
 refresh()
 p.locator('#groups button').nth(2).click()
 check('all',['南3楼大屏1','展厅','北2楼大屏2','北2楼大屏10','智慧屏','教师甲','教师乙'])
 assert p.locator('.buildingTitle').all_text_contents()==['南楼2 台','北楼2 台','楼栋待定1 台']
 assert '5 台' in p.locator('.networkTitle .groupShot').first.text_content()
 p.fill('#filter','南楼')
 assert p.locator('article h2').all_text_contents()==['南3楼大屏1','展厅']
 assert p.locator('.buildingTitle').count()==1
 p.locator('.editDevice').last.click()
 assert p.locator('.teacherSection select').input_value()=='south'
 p.select_option('#deviceGroup','students')
 assert p.locator('.teacherSection').is_hidden()
 p.click('#deviceCancel')
 p.click('#resetFilter')
 for w in (320,393,430):
  p.set_viewport_size(dict(width=w,height=900))
  assert p.evaluate('document.documentElement.scrollWidth<=innerWidth'),w
 print('PASS: smart displays, building order, router exclusion, manual assignment and search')
 m.update(superadmin=False,groups=None,teacherRouters=None,rows=rows[:6],rights=['status'])
 refresh();assert p.locator('#deviceStatus option').count()==6
 check('off',['B1','A4'])
 m.update(rights=['wake']);refresh()
 assert p.locator('#deviceStatus').is_hidden() and p.locator('article').count()==6
 assert p.locator('#softTab').is_visible() and p.locator('#trafficTab').is_hidden()
 p.click('#softTab');p.wait_for_selector('[data-app=paint]')
 assert p.locator('#pathPanel').is_hidden() and p.locator('#updatePanel').is_hidden()
 def options():return p.locator('#starget option').evaluate_all('opts=>opts.map(o=>o.value)')
 assert options()==['','custom','students','A1','B1'],options()
 p.select_option('#starget','custom');p.click('[data-pick="A1"]')
 assert p.locator('[data-key="up"]').is_enabled()
 for w in (320,393,430):
  p.set_viewport_size(dict(width=w,height=900))
  assert p.evaluate('document.documentElement.scrollWidth<=innerWidth'),w
 m.update(scope='A1',rows=rows[:1],grouped=False)
 software.update(scope='single',rows=software['rows'][:1])
 refresh();assert p.locator('#soft').is_hidden()
 p.click('#softTab');p.wait_for_selector('[data-app=paint]')
 assert options()==['','A1'] and p.input_value('#starget')=='A1'
 m.update(state='pending');refresh()
 assert p.locator('#switcher').is_hidden() and not options()
 print('PASS: software tab, group selector, single device, restricted panels, stale list reset')
 assert not errors,errors
 print('PASS: status options, search, reset, refresh, router grouping, complete batch scope, permission downgrade, 320-430px')
