"""Shared wallpaper library. Only a registered device can fetch its assigned JPEG."""
import io,os,hashlib,secrets,json,time
from pathlib import Path
from threading import Lock
from PIL import Image,ImageOps
from flask import abort,request,send_file,jsonify
import rollout
root=Path(os.environ.get('STATE_DIRECTORY','/var/lib/wolpanel'))/'walls'
root.mkdir(mode=0o700,parents=True,exist_ok=True)
catalog=root/'catalog.json'
state=json.loads(catalog.read_text()) if catalog.exists() else {'images':{},'jobs':{}}
images=state['images']
jobs=state['jobs']
mutex=Lock()
processing=Lock()
attempts={}
labels={'pending':'等待接入','waiting':'等待桌面登录','sending':'正在应用','applied':'已应用','download':'下载校验失败','image':'图片解码失败','storage':'写入失败','setting':'系统设置失败'}

def save():
    tmp=catalog.with_suffix('.new')
    tmp.write_text(json.dumps(state,ensure_ascii=False))
    tmp.replace(catalog)

def next_number():
    state['last_number']=state.get('last_number',0)+1
    return str(state['last_number']).zfill(3)

if any('number' not in i for i in images.values()):
    state['last_number']=max([state.get('last_number',0)]+[int(i.get('number',0)) for i in images.values()])
    for image in images.values():
        if 'number' not in image:image['number']=next_number()
    save()

def upload():
    if not processing.acquire(False):abort(429)
    try:
        if not request.content_length or request.content_length>12*1024*1024:abort(413)
        try:
            with Image.open(io.BytesIO(request.get_data()),formats=['JPEG','PNG','WEBP']) as src:
                if src.width*src.height>24000000 or getattr(src,'is_animated',False):abort(422)
                img=ImageOps.exif_transpose(src)
                img.thumbnail((3840,2160),Image.Resampling.LANCZOS)
                rgba=img.convert('RGBA')
                rgb=Image.new('RGB',img.size,'white')
                rgb.paste(rgba,mask=rgba.getchannel('A'))
                stream=io.BytesIO()
                rgb.save(stream,'JPEG',quality=94,subsampling=0)
                data=stream.getvalue()
                if len(data)>=16*1024*1024:abort(413)
        except (ValueError,SyntaxError,OSError,Image.DecompressionBombError):abort(422)
        key=hashlib.sha256(data).hexdigest()
        with mutex:
            if key not in images:
                if len(images)>=100:abort(409)
                (root/(key+'.jpg')).write_bytes(data)
                rgb.thumbnail((420,260))
                rgb.save(root/(key+'-small.jpg'),'JPEG',quality=85)
                name=request.args.get('name','').strip()[:80] or '壁纸'
                images[key]=dict(key=key,number=next_number(),name=name,width=img.width,height=img.height)
                save()
            return jsonify(key=key,number=images[key]["number"])
    finally:processing.release()

def library():
    with mutex:
        return jsonify(items=list(reversed(list(images.values()))))

def preview(key):
    with mutex:
        if key not in images:abort(404)
        return send_file(root/(key+('-small.jpg' if request.args.get('small') else '.jpg')),mimetype='image/jpeg')

def remove(key):
    with mutex:
        if key not in images:abort(404)
        if any(j['key']==key for j in jobs.values()):abort(409)
        del images[key]
        save()
        for suffix in ('.jpg','-small.jpg'):(root/(key+suffix)).unlink(missing_ok=True)
        return jsonify(ok=True)

def assign(group,data):
    key=data.get('key')
    target=data.get('target')
    if not isinstance(target,str) or (target!='all' and target not in group):abort(400)
    with mutex:
        if not isinstance(key,str) or key not in images:abort(404)
        if data.get('number',images[key]['number'])!=images[key]['number']:abort(409)
        count=0
        for k,d in group.items():
            if d['disabled'] or target not in ('all',k):continue
            jobs[k]=dict(key=key,id=secrets.token_hex(16),status='pending')
            attempts.pop(k,None)
            count+=1
        save()
        return jsonify(count=count)

def report(d):
    with mutex:
        j=jobs.get(d['id'])
        if not j:return None
        status=labels[j['status']]
        v=rollout.record(d).get('version')
        if v and rollout.number(v)<(1,3,0):status='需升级客户端'
        return dict(number=images[j['key']]['number'],name=images[j['key']]['name'],status=status,key=j['key'])

def command(d,mac):
    k=d['id']
    with mutex:
        j=jobs.get(k)
        if not j or j['status'] not in ('pending','waiting','sending'):return {}
        if rollout.number(rollout.record(d).get('version'))<(1,3,0) or rollout.busy(d):return {}
        if attempts.get(k,0)>time.monotonic():return {}
        attempts[k]=time.monotonic()+60
        if j['status']!='waiting':
            j['status']='waiting'
            save()
        return dict(id=j['id'],mac=mac,action='desktop')

def desktop(d,data):
    with mutex:
        j=jobs.get(d['id'])
        if not j:return '',204
        status=data.get('status')
        if status=='check':
            if data.get('id')==j['id']:
                if j['status']!='applied':
                    j['status']='applied'
                    save()
                return '',204
            j['status']='sending'
            save()
            resp=send_file(root/(j['key']+'.jpg'),mimetype='image/jpeg',conditional=False)
            resp.headers['X-Wall-ID']=j['id']
            resp.headers['X-Wall-SHA256']=j['key']
            return resp
        if data.get('id')!=j['id']:abort(409)
        if status not in ('applied','download','image','storage','setting'):abort(400)
        j['status']=status
        save()
        return '',204
