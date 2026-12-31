"""Read-only report from the terminal inventory host to the private CA console."""

import hashlib
import hmac
import http.client
import json
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit


def clients(conf):
    state = Path(conf["state"])

    def read(name):
        return json.loads((state / (name + ".json")).read_text())

    profiles = read("profiles")
    enrolled = read("enrolled")
    names = {}
    for line in Path(conf["seats"]).read_text().splitlines():
        if not line.strip():
            continue
        name, addresses = line.split()
        if "停用" not in name:
            names[addresses.split(";")[0].replace(":", "").lower()] = name
    names.update({k: v.get("name") or "新增设备" for k, v in enrolled.items()})
    devices = read("rollout")["devices"]
    results = []
    for number, (key, name) in enumerate(names.items(), 1):
        name = profiles.get(key, {}).get("name") or name
        record = devices.get(key, {})
        results.append(
            dict(
                name=name or f"设备 {number}",
                policy=record.get("schoolPolicy", {}),
                checked=record.get("policyAt", 0),
                repaired=record.get("repairedAt", 0),
                trust=record.get("schoolTrust") or "unknown",
                status=record.get("status") or "未上报",
                version=record.get("version") or "—",
            )
        )
    return sorted(results, key=lambda row: row["name"])


def send(conf):
    context = ssl.create_default_context(cafile=conf["root"])

    def check(target):
        try:
            with socket.create_connection((target, conf["targets"][target]), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=target) as tls:
                    return hashlib.sha256(tls.getpeercert(True)).hexdigest()
        except OSError:
            return ""

    with ThreadPoolExecutor(max_workers=4) as pool:
        tls = dict(zip(conf["targets"], pool.map(check, conf["targets"])))
    data = json.dumps(
        dict(ts=int(time.time()), clients=clients(conf), tls=tls), ensure_ascii=False
    ).encode()
    mac = hmac.new(Path(conf["secret"]).read_bytes(), data, "sha256").hexdigest()
    dest = urlsplit(conf["url"])
    if dest.scheme != "https" or dest.path != "/ingest":
        raise ValueError("Invalid endpoint")
    conn = http.client.HTTPSConnection(dest.hostname, dest.port, timeout=10, context=context)
    try:
        conn.request("POST", dest.path, data, {"Content-Type": "application/json", "X-Report": mac})
        result = conn.getresponse()
        if result.status != 200:
            raise RuntimeError(f"Report rejected ({result.status})")
    finally:
        conn.close()


if __name__ == "__main__":
    send(json.loads(Path(sys.argv[1]).read_text()))
