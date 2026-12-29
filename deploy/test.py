"""Run Flask tests in a disposable directory with a synthetic roster and signed fixture."""
import hashlib,json,os,shutil,subprocess,sys,tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

repo=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as folder:
    root=Path(folder)
    for p in [*repo.glob('*.py'),repo/'index.html',repo/'wechat.html',repo/'mobile.html',repo/'software.html',repo/'device_card.html',repo/'traffic.html']:
        shutil.copyfile(p,root/p.name)
    shutil.copyfile(repo/'deploy/mac_list.example',root/'mac_list.txt')
    (root/'password.hash').write_text('test disabled')
    version=(repo/'VERSION').read_text().strip()
    key=Ed25519PrivateKey.generate()
    (root/'release.pub').write_text(key.public_key().public_bytes_raw().hex())
    payload=b'test fixture only'
    (root/'ClassPowerSetup.exe').write_bytes(payload)
    digest=hashlib.sha256(payload).hexdigest()
    sig=key.sign(f'ClassPower/windows-amd64/{version}/{digest}'.encode()).hex()
    (root/'release.json').write_text(json.dumps(dict(version=version,sha256=digest,signature=sig)))
    env=dict(os.environ,WOL_HOST='192.0.2.5',WOL_CONFIG=folder,
             WOL_TRUSTED_IP='192.0.2.99',WOL_TRUSTED_MAC='02:00:00:00:00:99')
    for script in sorted(root.glob('test_*.py')):
        subprocess.run([sys.executable,'-B',script.name],cwd=root,env=env,check=True)
