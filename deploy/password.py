"""Generate a new password.hash in the current directory without echoing the password."""
import getpass,hashlib,os,secrets
from pathlib import Path
password=getpass.getpass('管理密码: ')
if not password or password!=getpass.getpass('再次输入: '):
    raise SystemExit('密码为空或不匹配')
salt=secrets.token_hex(16)
digest=hashlib.pbkdf2_hmac('sha256',password.encode(),salt.encode(),600000).hex()
os.umask(0o077)
with Path('password.hash').open('x') as f:
    f.write(salt+' '+digest+'\n')
