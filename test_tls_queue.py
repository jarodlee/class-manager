"""Loopback-only test. No real desktops, certificates, commands or screen content."""
import base64
import datetime as dt
import hashlib
import http.client
import io
import ipaddress
import json
import os
import secrets
import socket
import ssl
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from PIL import Image


def test_certificate(folder):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'loopback')])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().issuer_name(subject).subject_name(subject)
            .serial_number(x509.random_serial_number()).public_key(key.public_key())
            .not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), False)
            .sign(key, hashes.SHA256()))
    (folder/'key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (folder/'cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return ssl.create_default_context(cafile=str(folder/'cert.pem'))


with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(STATE_DIRECTORY=tmp, WOL_CONFIG=tmp, WOL_HOST='127.0.0.1')
    folder = Path(tmp)
    (folder/'password.hash').write_text('test disabled')
    context = test_certificate(folder)
    import panel as p

    active = [d for d in p.devices.values() if not d['disabled']][:50]
    assert len(active) == 50
    peers = {f'127.0.0.{i}': d['macs'][0] for i, d in enumerate(active, 10)}
    p.neigh = lambda ip: {ip: peers[ip]}
    data = io.BytesIO()
    Image.effect_noise((1280, 720), 64).convert('RGB').save(data, 'JPEG', quality=75)
    jpeg = base64.b64encode(data.getvalue()).decode()
    assert 200000 < len(jpeg) < 980000

    server = p.Server(('127.0.0.1', 0), p.app, numthreads=20, request_queue_size=128, timeout=15)
    adapter = p.MigrationTLS(folder)
    p.enable_parallel_tls(server, adapter)
    server.prepare()
    thread = threading.Thread(target=server.serve, daemon=True)
    thread.start()
    address = server.socket.getsockname()
    started = time.monotonic()
    barrier = threading.Barrier(len(active))
    lock = threading.Lock()
    results = []

    def simulate(i):
        ip = f'127.0.0.{i+10}'
        d = active[i]
        proof = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
        headers = {'Host':'127.0.0.1:5443', 'X-ClassPower-Identity':proof, 'Content-Type':'application/json'}
        conn = http.client.HTTPSConnection(*address, context=context, timeout=5, source_address=(ip, 0))

        def send(status, **more):
            body = json.dumps(dict(macs=d['macs'], status=status, version=p.rollout.version, **more))
            conn.request('POST', '/agent/desktop', body, headers)
            response = conn.getresponse()
            raw = response.read()
            assert response.status == 200, (response.status, raw[:90])
            return json.loads(raw)

        with p.lock:
            d.update(ip=ip, proof=proof, beat=p.now())
            p.rollout.record(d)['version'] = p.rollout.version
            p.cards.enqueue(d, 'test', '测试', group=True)
        barrier.wait(timeout=6)
        try:
            while True:
                job = send('controls')
                if 'id' in job:
                    break
                time.sleep(job['wait']/1000)
                with p.lock:
                    d['beat'] = p.now()
            assert job['kind']=='snapshot'
            time.sleep(5.2)
            before = time.monotonic()
            assert send('snapshot', id=job['id'], result='ok', jpeg=jpeg)['ok']
            with lock:
                results.append(time.monotonic()-before)
            assert p.cards.path(d).is_file()
        finally:
            conn.close()

    try:
        # Partial handshakes must not stall dispatch or uploads to other connections.
        slow = [socket.create_connection(address, timeout=2) for _ in range(3)]
        with ThreadPoolExecutor(len(active)) as workers:
            jobs = [workers.submit(simulate, i) for i in range(len(active))]
            for job in jobs:
                job.result(timeout=35)
        assert len(results) == 50 and not p.cards.pending
        print(f'PASS: 50/50 synthetic uploads, {len(jpeg)} encoded bytes each, '
              f'max upload {max(results):.2f}s, total {time.monotonic()-started:.2f}s')
    finally:
        for sock in slow:
            sock.close()
        server.stop()
        thread.join(timeout=5)
        server.ssl_adapter.shutdown()
