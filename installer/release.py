"""Sign the built installer on the release Mac. The private key never goes to the web server."""
import sys,hashlib,json,os,re
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
keyfile=Path(os.environ.get('CLASSPOWER_KEY',Path.home()/'Library/Application Support/ClassPower/release.key'))
if sys.argv[1:] == ['init'] and not keyfile.exists():
    keyfile.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with os.fdopen(os.open(keyfile,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as f:
        f.write(Ed25519PrivateKey.generate().private_bytes_raw())
key=Ed25519PrivateKey.from_private_bytes(keyfile.read_bytes())
pub=key.public_key().public_bytes_raw().hex()
if sys.argv[1:] == ['init']:
    Path('release.pub').write_text(pub)
    sys.exit()
assert pub==Path('release.pub').read_text()
version=Path('VERSION').read_text().strip()
assert re.fullmatch(r'[1-9]\d{0,2}\.(?:0|[1-9]\d{0,2})\.(?:0|[1-9]\d{0,2})',version)
data=Path('ClassPowerSetup.exe').read_bytes()
assert data[:2]==b'MZ' and 1000000<len(data)<33554432
digest=hashlib.sha256(data).hexdigest()
sig=key.sign(f'ClassPower/windows-amd64/{version}/{digest}'.encode()).hex()
Path('release.json').write_text(json.dumps(dict(version=version,sha256=digest,signature=sig),indent=2))
