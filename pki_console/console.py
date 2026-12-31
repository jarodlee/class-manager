"""Private HTTPS admin console. Only public certificates are served, by fingerprint."""

import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import time
from collections import defaultdict
from contextlib import closing
from pathlib import Path
from threading import RLock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from flask import Flask, abort, jsonify, request, Response, send_file

UTC = dt.timezone.utc
LOCK = RLock()
BASE = Path(__file__).resolve().parent


def db_at(folder):
    db = sqlite3.connect(folder / "console.sqlite", timeout=5, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts INTEGER, who TEXT, action TEXT, detail TEXT);
        CREATE TABLE IF NOT EXISTS applications(id INTEGER PRIMARY KEY, ts INTEGER, target TEXT, state TEXT, fingerprint TEXT);
        CREATE TABLE IF NOT EXISTS feeds(id INTEGER PRIMARY KEY, ts INTEGER, body TEXT);
        CREATE TABLE IF NOT EXISTS logins(digest TEXT PRIMARY KEY, expires INTEGER);
    """
    )
    return db


def code(folder, local=False):
    """Generate a single-use code on the administrator's Mac, never from HTTP."""
    value = secrets.token_urlsafe(32) if local else "%012d" % secrets.randbelow(10**12)
    with closing(db_at(folder)) as db:
        db.execute("DELETE FROM logins WHERE expires <= ?", (time.time(),))
        db.execute(
            "INSERT INTO logins VALUES(?,?)",
            (hashlib.sha256(value.encode()).hexdigest(), int(time.time()) + 180),
        )
    return value


def fp(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def target_name(value):
    if not isinstance(value, str) or len(value) > 253:
        abort(400)
    try:
        ip = ipaddress.ip_address(value)
        if (
            ip.version != 4
            or not ip.is_private
            or ip.is_loopback
            or ip.is_unspecified
            or ip.is_link_local
        ):
            abort(400)
        return str(ip)
    except ValueError:
        if not re.fullmatch(r"(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value):
            abort(400)
        return value.lower()


def create(folder):
    folder = Path(folder).resolve()
    conf = json.loads((folder / "site.json").read_text())
    ca = Path(conf["ca"])
    crls = Path(conf["crls"])
    targets = conf["targets"]
    root, issuer = [
        x509.load_pem_x509_certificate((ca / (s + ".pem")).read_bytes()) for s in ("root", "ip-issuer")
    ]
    if fp(root) != conf["root"] or fp(issuer) != conf["issuer"]:
        raise RuntimeError("Unexpected trust anchor")
    root.verify_directly_issued_by(root)
    issuer.verify_directly_issued_by(root)
    feed_key = (folder / "feed.key").read_bytes()
    if len(feed_key) < 32:
        raise RuntimeError("Missing feed secret")
    sessions = {}
    fails = defaultdict(list)
    app = Flask(__name__, static_folder=None)
    app.config.update(MAX_CONTENT_LENGTH=256 * 1024)
    network = ipaddress.ip_network(conf["network"])

    def log(db, action, detail, who=None):
        db.execute(
            "INSERT INTO events(ts,who,action,detail) VALUES(?,?,?,?)",
            (int(time.time()), who or request.headers["X-Real-IP"], action, detail),
        )

    def inventory():
        items = {fp(c): c for c in (root, issuer)}
        for f in ca.glob("[0-9]*-*.pem"):
            if not re.fullmatch(r"\d+-\d+\.pem", f.name):
                continue
            c = x509.load_pem_x509_certificate(f.read_bytes())
            if c.issuer != issuer.subject:
                continue
            c.verify_directly_issued_by(issuer)
            items[fp(c)] = c
        return items

    def revocations():
        serials = set()
        lists = []
        for name, signer in [("root", root), ("issuer", issuer)]:
            crl = x509.load_der_x509_crl((crls / (name + ".crl")).read_bytes())
            if not crl.is_signature_valid(signer.public_key()) or crl.issuer != signer.subject:
                abort(503)
            lists.append(int(crl.next_update_utc.timestamp()))
            if name == "issuer":
                serials.update(c.serial_number for c in crl)
            elif crl.get_revoked_certificate_by_serial_number(issuer.serial_number):
                abort(503)
        return serials, lists

    def queued_revocations():
        path = ca / "issuer2.revoked"
        if not path.exists():
            return set()
        return {int(line.strip(), 16) for line in path.read_text().splitlines() if line.strip()}

    def latest(db):
        f = db.execute("SELECT body FROM feeds WHERE id=1").fetchone()
        return json.loads(f[0]) if f else dict(ts=0, clients=[], tls={})

    # Only the two dedicated loopback listeners may set this flag. The LAN
    # listener strips it and replaces X-Real-IP with the socket peer.
    def local_entry():
        return (
            request.headers.get("X-Console-Loopback") == "yes"
            and request.headers.get("X-Real-IP") in ("127.0.0.1", "::1")
            and request.host in ("localhost:8443", "127.0.0.1:8443")
        )

    def binding():
        # A browser may switch between IPv4 and IPv6 for localhost.
        return request.host if local_entry() else request.headers["X-Real-IP"]

    @app.before_request
    def guard():
        peer = request.headers.get("X-Real-IP", "")
        try:
            remote = ipaddress.ip_address(peer)
        except ValueError:
            abort(403)
        local = local_entry()
        if not local and (remote not in network or request.host != conf["origin"][8:]):
            abort(403)
        if request.path == "/ingest":
            if local or request.method != "POST" or peer != conf["sender"]:
                abort(403)
            return
        origin = "https://" + request.host if local else conf["origin"]
        if request.method == "POST" and (request.headers.get("Origin") != origin or not request.is_json):
            abort(403)
        if request.path == "/local-login":
            if not local or request.method != "POST" or request.headers.get("Sec-Fetch-Site") != "same-origin":
                abort(403)
            return
        if local and request.path == "/login":
            abort(403)
        if request.path in ("/", "/logo.png", "/login"):
            return
        token = request.headers.get("Authorization", "")
        with LOCK:
            record = sessions.get(token)
            if not record or record[0] != binding() or record[1] < time.time():
                abort(401)

    @app.after_request
    def protect(r):
        r.headers.update(
            {
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Cross-Origin-Opener-Policy": "same-origin",
                "Cross-Origin-Resource-Policy": "same-origin",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'nonce-"
                + getattr(request, "nonce", "none")
                + "'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            }
        )
        return r

    @app.get("/")
    def index():
        request.nonce = secrets.token_urlsafe(24)
        return (BASE / "console.html").read_text().replace("__NONCE__", request.nonce)

    @app.get("/logo.png")
    def logo():
        return send_file(folder / "school.png", mimetype="image/png")

    def issue_session(db, detail):
        now = time.time()
        for k, v in list(sessions.items()):
            if v[1] < now:
                del sessions[k]
        token = secrets.token_urlsafe(36)
        sessions["Bearer " + token] = (binding(), now + 3600)
        log(db, "登录", detail)
        return jsonify(token=token)

    @app.post("/local-login")
    def local_login():
        if request.get_json() != {}:
            abort(400)
        with LOCK, closing(db_at(folder)) as db:
            return issue_session(db, "本机免密 · " + request.host)

    @app.post("/login")
    def login():
        body = request.get_json()
        src = request.headers["X-Real-IP"]
        value = body.get("code") if isinstance(body, dict) else None
        if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9]{12}|[a-zA-Z0-9_-]{43})", value):
            abort(400)
        if len(value) == 43 and src != conf["mac"]:
            abort(403)
        now = time.time()
        with LOCK, closing(db_at(folder)) as db:
            fails[src] = [t for t in fails[src] if now - t < 300]
            if len(fails[src]) >= 6:
                abort(429)
            changes = db.execute(
                "DELETE FROM logins WHERE digest=? AND expires>?",
                (hashlib.sha256(value.encode()).hexdigest(), now),
            ).rowcount
            if not changes:
                fails[src].append(now)
                log(db, "登录失败", "无效或已过期的一次性口令")
                abort(401)
            fails[src].clear()
            return issue_session(db, "超级管理员")

    @app.post("/logout")
    def logout():
        with LOCK, closing(db_at(folder)) as db:
            sessions.pop(request.headers["Authorization"], None)
            log(db, "退出", "结束会话")
        return jsonify(ok=True)

    @app.post("/ingest")
    def ingest():
        raw = request.get_data()
        tag = hmac.new(feed_key, raw, "sha256").hexdigest()
        if not hmac.compare_digest(request.headers.get("X-Report", "").encode(), tag.encode()):
            abort(403)
        data = request.get_json()
        if (
            not isinstance(data, dict)
            or type(data.get("ts")) != int
            or abs(time.time() - data["ts"]) > 120
            or not isinstance(data.get("clients"), list)
            or not isinstance(data.get("tls"), dict)
            or set(data["tls"]) != set(targets)
        ):
            abort(400)
        with LOCK, closing(db_at(folder)) as db:
            old = latest(db)
            if data["ts"] <= old["ts"]:
                abort(409)
            known = inventory()
            allowed = ("installed", "unknown", "missing", "unavailable")
            core = {"name", "version", "status", "trust"}
            for row in data["clients"]:
                if (
                    not isinstance(row, dict)
                    or set(row) not in (core, core | {"policy", "checked", "repaired"})
                    or not all(isinstance(row[k], str) and len(row[k]) <= 256 for k in core)
                    or row["trust"] not in allowed
                ):
                    abort(400)
                policy = row.get("policy", {})
                if (
                    not isinstance(policy, dict)
                    or set(policy) - {"firefox", "chrome", "edge", "firefoxHome", "repair"}
                    or any(type(row.get(k, 0)) is not int or not 0 <= row.get(k, 0) < 2**40
                           for k in ("checked", "repaired"))
                ):
                    abort(400)
                for key, value in policy.items():
                    choices = (("ok", "repaired", "failed", "blocked", "disabled", "error", "invalid")
                               if key == "repair" else ("set", "conflict", "waiting", "disabled", "error"))
                    if value not in choices:
                        abort(400)
            for target, digest in data["tls"].items():
                if not isinstance(digest, str):
                    abort(400)
                if digest and (
                    digest not in known
                    or target
                    != known[digest].subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
                ):
                    data["tls"][target] = ""
                if old["tls"].get(target) != data["tls"][target]:
                    log(
                        db,
                        "服务检查",
                        target + (" · 已验证 " + digest[:12] if data["tls"][target] else " · 待核查"),
                        "监测服务",
                    )
            db.execute(
                "INSERT OR REPLACE INTO feeds VALUES(1,?,?)",
                (data["ts"], json.dumps(data, ensure_ascii=False)),
            )
        return jsonify(ok=True)

    @app.get("/data")
    def data():
        with LOCK, closing(db_at(folder)) as db:
            info = latest(db)
            certs = inventory()
            revoked, lists = revocations()
            pending = queued_revocations() - revoked
            rows = []
            for digest, c in certs.items():
                name = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
                kind = "root" if c == root else "issuer" if c == issuer else "leaf"
                rows.append(
                    dict(
                        name=name,
                        key=digest,
                        kind=kind,
                        serial=format(c.serial_number, "X"),
                        start=int(c.not_valid_before_utc.timestamp()),
                        end=int(c.not_valid_after_utc.timestamp()),
                        pending=c.serial_number in pending,
                        revoked=c.serial_number in revoked,
                        active=info["tls"].get(name) == digest,
                    )
                )
            return jsonify(
                servers=targets,
                feed=info,
                certs=sorted(rows, key=lambda x: -x["start"]),
                crls=lists,
                now=int(time.time()),
                events=[dict(r) for r in db.execute("SELECT * FROM events ORDER BY id DESC LIMIT 200")],
                requests=[
                    dict(r) for r in db.execute("SELECT * FROM applications ORDER BY id DESC LIMIT 100")
                ],
            )

    @app.get("/public/<digest>/<fmt>")
    def public(digest, fmt):
        if fmt not in ("cer", "pem", "chain"):
            abort(404)
        c = inventory().get(digest)
        if c is None:
            abort(404)
        content = c.public_bytes(
            serialization.Encoding.DER if fmt == "cer" else serialization.Encoding.PEM
        )
        if fmt == "chain" and c != issuer and c != root:
            content += issuer.public_bytes(serialization.Encoding.PEM)
        with closing(db_at(folder)) as db:
            log(db, "下载公钥证书", digest[:12] + " · " + fmt)
        return Response(content, mimetype="application/octet-stream")

    @app.post("/apply")
    def apply():
        body = request.get_json()
        if not isinstance(body, dict):
            abort(400)
        target = target_name(body.get("target"))
        pem = body.get("csr", "")
        if body.get("confirm") != target or not isinstance(pem, str) or len(pem) > 16384:
            abort(400)
        with LOCK, closing(db_at(folder)) as db:
            if target not in targets:
                if pem:
                    abort(400)
                if db.execute(
                    "SELECT 1 FROM applications WHERE target=? AND state='待扩展授权'", (target,)
                ).fetchone():
                    abort(409)
                db.execute(
                    "INSERT INTO applications(ts,target,state) VALUES(?,?,?)",
                    (int(time.time()), target, "待扩展授权"),
                )
                log(db, "登记新地址", target)
                return jsonify(message="已登记。需在 Mac 上扩展签发授权后再提交 CSR。")
            if not re.fullmatch(
                r"-----BEGIN CERTIFICATE REQUEST-----[a-zA-Z0-9+/=\s]+-----END CERTIFICATE REQUEST-----",
                pem,
            ):
                abort(400)
            try:
                req = x509.load_pem_x509_csr(pem.encode())
                names = req.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                key = req.public_key()
                if (
                    not req.is_signature_valid
                    or len(names) != 1
                    or names[0].value != target
                    or not isinstance(key, rsa.RSAPublicKey)
                    or key.key_size < 2048
                ):
                    abort(400)
            except (ValueError, TypeError):
                abort(400)
            revoked, lists = revocations()
            if min(lists) <= time.time() or queued_revocations() - revoked:
                abort(503)
            for c in inventory().values():
                if c.public_key() == key and (c.serial_number in revoked or c in (issuer, root)):
                    abort(409)
            tag = str(time.time_ns())
            num = str(int(target.split(".")[-1]))
            stem = ca / (tag + "-" + num)
            log(db, "签发请求", target)
            with stem.with_suffix(".csr").open("x") as f:
                f.write(pem + "\n")
            try:
                subprocess.run(
                    [sys.executable, str(ca / "school_ca.py"), "sign", num, tag],
                    cwd=ca,
                    capture_output=True,
                    check=True,
                    timeout=30,
                )
                c = x509.load_pem_x509_certificate(stem.with_suffix(".pem").read_bytes())
                c.verify_directly_issued_by(issuer)
                if (
                    c.public_key() != key
                    or c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value != target
                ):
                    raise ValueError()
            except Exception:
                log(db, "签发失败", target)
                abort(503)
            db.execute(
                "INSERT INTO applications(ts,target,state,fingerprint) VALUES(?,?,?,?)",
                (int(time.time()), target, "已签发", fp(c)),
            )
            log(db, "签发成功", target + " · " + fp(c)[:12])
            return jsonify(message="已签发。证书待部署，当前网站未变动。", key=fp(c))

    @app.post("/revoke")
    def revoke():
        body = request.get_json()
        if not isinstance(body, dict) or not isinstance(body.get("key"), str):
            abort(400)
        with LOCK, closing(db_at(folder)) as db:
            c = inventory().get(body["key"])
            if not c or c in (root, issuer):
                abort(403)
            if body.get("confirm") != "吊销 " + fp(c)[-12:]:
                abort(400)
            info = latest(db)
            name = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            if (
                time.time() - info["ts"] > 180
                or not info["tls"].get(name)
                or info["tls"][name] == fp(c)
            ):
                return jsonify(error="请先部署替代证书，等监测确认已切换后再吊销旧证书。"), 409
            revoked, lists = revocations()
            replacement = inventory().get(info["tls"][name])
            if min(lists) <= time.time() or queued_revocations() - revoked:
                abort(503)
            if (
                not replacement
                or replacement.serial_number in revoked
                or c.serial_number in revoked
                or replacement.not_valid_after_utc.timestamp() <= time.time()
            ):
                abort(409)
            with (ca / "issuer2.revoked").open("a+") as f:
                f.seek(0)
                previous = f.read()
                if previous and not previous.endswith("\n"):
                    f.write("\n")
                f.write(format(c.serial_number, "X") + "\n")
                f.flush()
                os.fsync(f.fileno())
            log(db, "登记吊销", name + " · " + fp(c)[:12])
            try:
                subprocess.run(
                    [sys.executable, str(ca / "publish_crl.py")],
                    cwd=ca,
                    capture_output=True,
                    check=True,
                    timeout=30,
                )
                if c.serial_number not in revocations()[0]:
                    raise ValueError()
            except Exception:
                log(db, "吊销列表待发布", name)
                return jsonify(error="吊销已登记，发布暂未确认。请检查 Mac 上的吊销服务。"), 503
            log(db, "已发布吊销列表", name + " · " + fp(c)[:12])
            return jsonify(message="已吊销并更新吊销列表。")

    return app


if __name__ == "__main__":
    os.umask(0o077)
    folder = Path(os.environ["PKI_HOME"]).resolve()
    if sys.argv[1:] == ["open"]:
        origin = json.loads((folder / "site.json").read_text())["origin"]
        url = origin + "/#" + code(folder, True)
        subprocess.run(
            ["/usr/bin/osascript", "-"],
            text=True,
            check=True,
            capture_output=True,
            input='tell application "Safari"\nactivate\nopen location "' + url + '"\nend tell',
        )
    elif sys.argv[1:] == ["code"]:
        print(code(folder))
    else:
        from waitress import serve

        serve(
            create(folder),
            unix_socket=str(folder / "web.sock"),
            unix_socket_perms="600",
            threads=4,
            max_request_body_size=262144,
        )
