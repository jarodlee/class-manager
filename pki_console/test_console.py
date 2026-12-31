"""Run in an isolated directory, with disposable keys and mock CA adapters."""

import datetime as dt
import hashlib
import hmac
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from console import create, code, fp
import report

HOST = "192.0.2.1"
SOURCE = "192.0.2.2"
ORIGIN = "https://" + HOST + ":8443"
NOW = dt.datetime.now(dt.timezone.utc)


def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def cn(s):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, s)])


def cert(subject, public, signer, issuer, ca=True):
    return (
        x509.CertificateBuilder()
        .subject_name(cn(subject))
        .issuer_name(issuer)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(hours=1))
        .not_valid_after(NOW + dt.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca, None), critical=True)
        .sign(signer, hashes.SHA256())
    )


def crl(path, signer, issuer, serials=()):
    c = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer)
        .last_update(NOW)
        .next_update(NOW + dt.timedelta(days=1))
    )
    for serial in serials:
        c = c.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(NOW).build()
        )
    path.write_bytes(c.sign(signer, hashes.SHA256()).public_bytes(ser.Encoding.DER))


class ConsoleTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = self.folder = Path(tmp.name)
        root_key = key()
        self.signer = key()
        root = cert("test-root", root_key.public_key(), root_key, cn("test-root"))
        self.issuer = cert("test-issuer", self.signer.public_key(), root_key, root.subject)
        self.active = cert(HOST, key().public_key(), self.signer, self.issuer.subject, False)
        for name, item in [("root", root), ("ip-issuer", self.issuer), ("1-1", self.active)]:
            (p / (name + ".pem")).write_bytes(item.public_bytes(ser.Encoding.PEM))
        crl(p / "root.crl", root_key, root.subject)
        crl(p / "issuer.crl", self.signer, self.issuer.subject)
        self.secret = os.urandom(40)
        (p / "feed.key").write_bytes(self.secret)
        conf = dict(
            origin=ORIGIN,
            mac=HOST,
            sender=SOURCE,
            network="192.0.2.0/24",
            targets={HOST: {"port": 443}},
            ca=str(p),
            crls=str(p),
            root=fp(root),
            issuer=fp(self.issuer),
        )
        (p / "site.json").write_text(json.dumps(conf))
        self.app = create(p)
        self.client = self.app.test_client()
        self.headers = {"X-Real-IP": HOST, "Origin": ORIGIN}

    def call(self, path, body=None, headers=None):
        return self.client.open(
            path,
            base_url=ORIGIN,
            method="POST" if body is not None else "GET",
            headers=headers or self.headers,
            json=body,
        )

    def login(self):
        pin = code(self.folder)
        result = self.call("/login", {"code": pin})
        self.assertEqual(result.status_code, 200)
        self.headers["Authorization"] = "Bearer " + result.json["token"]
        self.assertEqual(self.call("/login", {"code": pin}).status_code, 401)

    def feed(self, ts, clients=None):
        data = json.dumps(dict(ts=ts, clients=clients or [], tls={HOST: fp(self.active)})).encode()
        header = {"X-Real-IP": SOURCE, "X-Report": hmac.new(self.secret, data, "sha256").hexdigest()}
        return self.client.post(
            "/ingest", base_url=ORIGIN, headers=header, data=data, content_type="application/json"
        )

    def test_access(self):
        self.assertEqual(self.call("/data").status_code, 401)
        self.assertEqual(self.call("/public/" + fp(self.active) + "/cer").status_code, 401)
        self.assertEqual(
            self.call(
                "/login", {"code": code(self.folder, True)}, dict(self.headers, **{"X-Real-IP": SOURCE})
            ).status_code,
            403,
        )
        self.login()
        self.assertEqual(
            self.call("/data", headers=dict(self.headers, **{"X-Real-IP": SOURCE})).status_code, 401
        )
        self.assertEqual(
            self.call("/logout", {}, dict(self.headers, Origin="https://invalid.test")).status_code, 403
        )
        self.assertEqual(self.call("/logout", {}).status_code, 200)
        self.assertEqual(self.call("/data").status_code, 401)

    def test_loopback(self):
        for host, peer in (("localhost", "::1"), ("localhost", "127.0.0.1"), ("127.0.0.1", "127.0.0.1")):
            origin = f"https://{host}:8443"
            headers = {
                "X-Real-IP": peer,
                "X-Console-Loopback": "yes",
                "Origin": origin,
                "Sec-Fetch-Site": "same-origin",
            }

            def post(path="/local-login", **extra):
                return self.client.post(path, base_url=origin, headers={**headers, **extra}, json={})

            def data():
                return self.client.get("/data", base_url=origin, headers=headers).status_code

            self.assertEqual(data(), 401)
            self.assertEqual(post(**{"X-Real-IP": SOURCE}).status_code, 403)
            self.assertEqual(post(**{"X-Console-Loopback": ""}).status_code, 403)
            self.assertEqual(post(**{"Sec-Fetch-Site": "cross-site"}).status_code, 403)
            self.assertEqual(post(Origin="https://localhost:443").status_code, 403)
            self.assertEqual(post(Origin="").status_code, 403)
            self.assertEqual(post("/ingest").status_code, 403)
            self.assertEqual(post("/login").status_code, 403)
            result = post()
            self.assertEqual(result.status_code, 200)
            headers["Authorization"] = "Bearer " + result.json["token"]
            self.assertEqual(data(), 200)
            if host == "localhost":
                headers["X-Real-IP"] = "127.0.0.1"
                self.assertEqual(data(), 200)
            self.assertEqual(self.call("/data", headers={**headers, **self.headers}).status_code, 401)
            other = "https://127.0.0.1:8443" if host == "localhost" else "https://localhost:8443"
            self.assertEqual(self.client.get("/data", base_url=other, headers=headers).status_code, 401)
            self.assertEqual(post("/logout").status_code, 200)
            self.assertEqual(data(), 401)

    def test_no_local_login_via_lan(self):
        for peer in (SOURCE, HOST, "127.0.0.1", "::1"):
            headers = {
                **self.headers,
                "X-Real-IP": peer,
                "X-Console-Loopback": "yes",
                "Sec-Fetch-Site": "same-origin",
            }
            self.assertEqual(self.call("/local-login", {}, headers).status_code, 403)

    def test_feed(self):
        self.assertEqual(self.call("/ingest", {}, {"X-Real-IP": SOURCE}).status_code, 403)
        now = int(time.time())
        self.assertEqual(self.feed(now - 600).status_code, 400)
        self.assertEqual(self.feed(now).status_code, 200)
        self.assertEqual(self.feed(now).status_code, 409)

    def test_managed_client_status(self):
        self.login()
        now = int(time.time())
        old = dict(name="Test", trust="missing", version="old", status="waiting")
        current = dict(old, trust="installed", checked=now, repaired=now,
                       policy=dict(repair="repaired", firefox="set", chrome="conflict",
                                   edge="set", firefoxHome="disabled"))
        self.assertEqual(self.feed(now, [old, current]).status_code, 200)
        self.assertEqual(self.call("/data").json["feed"]["clients"], [old, current])
        for bad in (dict(current, policy={"firefox":"other"}), dict(current, checked="abc"),
                    dict(current, policy={"address":"unknown"}), dict(current, policy=[])):
            self.assertEqual(self.feed(now + 1, [bad]).status_code, 400)

    def test_requests(self):
        self.login()
        a = {"target": "new.school.test", "confirm": "new.school.test"}
        self.assertEqual(self.call("/apply", dict(a, csr="x")).status_code, 400)
        self.assertEqual(self.call("/apply", a).status_code, 200)
        self.assertEqual(self.call("/apply", a).status_code, 409)
        self.assertEqual(
            self.call("/apply", dict(target=HOST, confirm=HOST, csr="private")).status_code, 400
        )
        self.assertEqual(
            self.call("/apply", dict(target=HOST, confirm=HOST, csr=self.csr(SOURCE))).status_code, 400
        )

    def csr(self, name):
        return (
            x509.CertificateSigningRequestBuilder()
            .subject_name(cn(name))
            .sign(key(), hashes.SHA256())
            .public_bytes(ser.Encoding.PEM)
            .decode()
            .strip()
        )

    def adapter(self, args, **kwargs):
        self.assertEqual(kwargs["cwd"], self.folder)
        if Path(args[1]).name == "school_ca.py":
            stem = self.folder / (args[-1] + "-" + args[-2])
            req = x509.load_pem_x509_csr(stem.with_suffix(".csr").read_bytes())
            leaf = cert(HOST, req.public_key(), self.signer, self.issuer.subject, False)
            stem.with_suffix(".pem").write_bytes(leaf.public_bytes(ser.Encoding.PEM))
        else:
            self.assertEqual(Path(args[1]).name, "publish_crl.py")
            serials = [int(x, 16) for x in (self.folder / "issuer2.revoked").read_text().splitlines()]
            crl(self.folder / "issuer.crl", self.signer, self.issuer.subject, serials)

    def test_lifecycle(self):
        self.login()
        with patch("console.subprocess.run", side_effect=self.adapter):
            new = self.call("/apply", dict(target=HOST, confirm=HOST, csr=self.csr(HOST))).json["key"]
            response = self.call("/public/" + new + "/chain")
            self.assertEqual(response.data.count(b"BEGIN CERTIFICATE"), 2)
            self.assertNotIn(b"PRIVATE", response.data)
            self.assertEqual(self.call("/public/" + new + "/key").status_code, 404)

            def revoke(digest):
                return self.call(
                    "/revoke", {"key": digest, "confirm": "吊销 " + digest[-12:]}
                ).status_code

            self.assertEqual(revoke(new), 409)
            self.assertEqual(self.feed(int(time.time())).status_code, 200)
            self.assertEqual(revoke(fp(self.active)), 409)
            self.assertEqual(revoke(fp(self.issuer)), 403)
            self.assertEqual(revoke(new), 200)
            self.assertEqual(revoke(new), 409)
            self.assertEqual(
                [c["key"] for c in self.call("/data").json["certs"] if c["revoked"]], [new]
            )

    def test_reporter(self):
        p = self.folder
        (p / "seats").write_text("A1 00:00:00:00:00:01\n停用 00:00:00:00:00:02\n")
        for name, data in [
            ("profiles", {}),
            ("enrolled", {"new": {"name": "Test"}}),
            ("rollout", {"devices": {"000000000001": {"schoolTrust": "installed"}}}),
        ]:
            (p / (name + ".json")).write_text(json.dumps(data))
        conf = dict(
            root=str(p / "root.pem"),
            state=str(p),
            seats=str(p / "seats"),
            secret=str(p / "feed.key"),
            url=ORIGIN + "/ingest",
            targets={HOST: 443},
        )
        with patch("report.http.client.HTTPSConnection") as http, patch(
            "report.socket.create_connection", side_effect=OSError
        ):
            http.return_value.getresponse.return_value.status = 200
            report.send(conf)
            method, path, data, headers = http.return_value.request.call_args.args
            self.assertEqual((method, path), ("POST", "/ingest"))
            self.assertNotIn(b"000000000001", data)
            self.assertEqual(
                [r["trust"] for r in json.loads(data)["clients"]], ["installed", "unknown"]
            )
            self.assertEqual(headers["X-Report"], hmac.new(self.secret, data, "sha256").hexdigest())


if __name__ == "__main__":
    unittest.main()
