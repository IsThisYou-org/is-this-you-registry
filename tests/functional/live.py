#!/usr/bin/env python3
"""Live functional tests against a read-only registry container.

Starts a local Knot parent primary, a mock JSON DoH API, and the registry
container, then exercises registration, renewal, cooldown, recovery,
expiry, quarantine, and health.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from registry.pow import grind_pow  # noqa: E402
from registry.recover import sign_recovery_proof  # noqa: E402
from support import generate_ksk, signed_zone  # noqa: E402

IMAGE = os.environ.get("REGISTRY_IMAGE", "is-this-you-registry:ci")
HTTP_PORT = 80
DOH_PORT = 18081
DNS_PORT = 15353
PARENT = "isthisyou.me"
NS = ["ns1.host-a.example", "ns2.host-a.example"]


class LiveZones:

    def __init__(self) -> None:
        self.zones: dict[str, dict] = {}


LIVE = LiveZones()


class DohHandler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):  # noqa: A003
        return

    def do_GET(self):  # noqa: N802
        from urllib.parse import parse_qs, urlparse

        query = parse_qs(urlparse(self.path).query)
        name = (query.get("name") or [""])[0].rstrip(".").lower()
        rdtype = (query.get("type") or ["A"])[0].upper()
        zone = LIVE.zones.get(name)
        answer = []
        if zone:
            for rrset in zone["rrsets"]:
                if rrset["type"] == rdtype:
                    for data in rrset["rrdatas"]:
                        answer.append({"name": name, "type": _type_code(rdtype), "TTL": rrset["ttl"], "data": data})
                elif rrset["type"] == "RRSIG":
                    for data in rrset["rrdatas"]:
                        if data.split()[0].upper() == rdtype:
                            answer.append({"name": name, "type": 46, "TTL": rrset["ttl"], "data": data})
        body = json.dumps({"Status": 0 if answer else 3, "Answer": answer, "AA": True}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _type_code(rdtype: str) -> int:
    return {"SOA": 6, "NS": 2, "DNSKEY": 48, "DS": 43}.get(rdtype, 0)


def http(method: str, path: str, payload=None, port=HTTP_PORT):
    data = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        method=method,
        headers={"Content-Type": "application/json"} if data else {},
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode())


def wait_health(timeout=40) -> None:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            status, body = http("GET", "/health")
            if status == 200 and body.get("status") == "ok":
                return
            last = (status, body)
        except Exception as exc:
            last = exc
        time.sleep(0.5)
    raise SystemExit(f"health check failed: {last}")


def start_knot(tmpdir: Path) -> subprocess.Popen:
    zone_file = tmpdir / "parent.zone"
    zone_file.write_text(
        f"{PARENT}. 300 IN SOA ns1.{PARENT}. hostmaster.{PARENT}. 1 3600 600 864000 60\n"
        f"{PARENT}. 300 IN NS ns1.{PARENT}.\n"
        f"ns1.{PARENT}. 300 IN A 127.0.0.1\n",
        encoding="utf-8",
    )
    conf = tmpdir / "knot.conf"
    conf.write_text(
        f"""
server:
    rundir: "{tmpdir}"
    listen: 127.0.0.1@{DNS_PORT}
database:
    storage: "{tmpdir}"
acl:
  - id: updates
    address: 127.0.0.1
    action: update
zone:
  - domain: {PARENT}
    file: "{zone_file}"
    acl: updates
""",
        encoding="utf-8",
    )
    proc = subprocess.Popen(["knotd", "-c", str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    sock = tmpdir / "knot.sock"
    for _ in range(50):
        if sock.exists():
            return proc
        time.sleep(0.1)
    err = proc.stderr.read().decode() if proc.stderr else ""
    raise SystemExit(f"knotd failed to start: {err}")


def write_config(path: Path, quarantine_days: int = 0) -> None:
    path.write_text(
        f"""
parent_zones:
  - name: {PARENT}
    parent_ns: [ns1.{PARENT}, ns2.{PARENT}]
    server: 127.0.0.1
    port: {DNS_PORT}
vetted_providers:
  - id: host-a
    name: Host A
    ns: [ns1.host-a.example, ns2.host-a.example]
    upload_url: https://upload.host-a.example/api/v1/zones
pow_difficulty: 8
pow_ttl_seconds: 120
recover_challenge_ttl_seconds: 300
lease_days: 365
renew_cooldown_days: 7
quarantine_days: {quarantine_days}
resolver_base_url: http://127.0.0.1:{DOH_PORT}/
log_level: info
""",
        encoding="utf-8",
    )


def register(domain: str, keys, serial=None):
    status, challenge = http("POST", "/v1/challenge", {"domain": domain})
    if status != 200:
        raise SystemExit(f"challenge failed: {status} {challenge}")
    counter = grind_pow(challenge["request_id"], domain, challenge["difficulty"])
    zone = signed_zone(domain, keys, ns=NS, serial=serial)
    status, body = http(
        "POST",
        "/v1/register",
        {
            "domain": domain,
            "pow": {
                "request_id": challenge["request_id"],
                "counter": counter,
                "token": challenge["token"],
            },
            "zone": zone,
        },
    )
    return status, body, zone


def parent_has_ds(domain: str) -> bool:
    out = subprocess.check_output(["dig", "+short", "@127.0.0.1", "-p", str(DNS_PORT), domain, "DS"], text=True)
    return bool(out.strip())


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="registry-live-"))
    data = tmp / "data"
    (data / "etc").mkdir(parents=True)
    write_config(data / "etc" / "config.yaml", quarantine_days=30)
    knot = start_knot(tmp)
    doh = ThreadingHTTPServer(("127.0.0.1", DOH_PORT), DohHandler)
    thread = threading.Thread(target=doh.serve_forever, daemon=True)
    thread.start()
    container = "registry-ci"
    subprocess.run(["docker", "rm", "-f", container],
                   check=False,
                   stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    run = subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--name",
            container,
            "--read-only",
            "--shm-size=64m",
            "--cap-add",
            "NET_BIND_SERVICE",
            "--network",
            "host",
            "-e",
            "SYSLOG_STDOUT=Y",
            "-v",
            f"{data}:/opt/data",
            IMAGE,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if run.returncode != 0:
        raise SystemExit(run.stderr)
    try:
        wait_health()
        status, health = http("GET", "/health")
        if status != 200 or health.get("status") != "ok":
            raise SystemExit(f"health failed: {status} {health}")
        status, check = http("GET", "/v1/check?domain=alice.isthisyou.me")
        if status != 200 or not check.get("available"):
            raise SystemExit(f"check failed: {status} {check}")

        hardware = generate_ksk()
        standby = generate_ksk()
        serial = int(time.time())
        status, body, zone = register("alice.isthisyou.me", [hardware, standby], serial=serial)
        if status != 200:
            raise SystemExit(f"register failed: {status} {body}")
        if len(body["ds"]) != 4:
            raise SystemExit(f"expected 4 DS records, got {body['ds']}")
        if not parent_has_ds("alice.isthisyou.me"):
            raise SystemExit("parent DS was not published")
        LIVE.zones["alice.isthisyou.me"] = signed_zone("alice.isthisyou.me", [hardware], serial=serial + 5)

        status, renewed = http("POST", "/v1/renew", {"domain": "alice.isthisyou.me"})
        if status != 200 or not renewed.get("renewed"):
            raise SystemExit(f"renew failed: {status} {renewed}")
        status, cooled = http("POST", "/v1/renew", {"domain": "alice.isthisyou.me"})
        if status != 200 or cooled.get("renewed") is not False:
            raise SystemExit(f"cooldown failed: {status} {cooled}")

        status, challenge = http("POST", "/v1/recover/challenge", {"domain": "alice.isthisyou.me"})
        if status != 200:
            raise SystemExit(f"recover challenge failed: {status} {challenge}")
        new_hardware = generate_ksk()
        new_standby = generate_ksk()
        new_zone = signed_zone("alice.isthisyou.me", [new_hardware, new_standby], serial=serial + 20)
        proof = sign_recovery_proof(standby[0], challenge["request_id"], "alice.isthisyou.me", new_zone)
        status, recovered = http(
            "POST",
            "/v1/recover",
            {
                "domain": "alice.isthisyou.me",
                "request_id": challenge["request_id"],
                "token": challenge["token"],
                "recovery_dnskey": standby[1].to_text(),
                "proof_signature": proof,
                "signed_zone": new_zone,
            },
        )
        if status != 200:
            raise SystemExit(f"recover failed: {status} {recovered}")
        if recovered["ds"] == body["ds"]:
            raise SystemExit("recovery did not replace DS records")

        # Force expiry and run one sweep. Quarantine is 30 days in this config.
        subprocess.check_call([
            "docker",
            "exec",
            container,
            "python3",
            "-c",
            "import sqlite3,time; c=sqlite3.connect('/opt/data/registry.db'); "
            "c.execute('UPDATE domains SET expires_at=? WHERE domain=?', (int(time.time())-1, 'alice.isthisyou.me')); "
            "c.commit()",
        ])
        subprocess.check_call([
            "docker",
            "exec",
            "-e",
            "PYTHONPATH=/app/src",
            container,
            "python3",
            "-c",
            "from registry.config import load_settings; from registry.store import Store; "
            "from registry.parent import backend_for; from registry.sweeper import sweep_once; "
            "s=load_settings(); st=Store(s.db_path); "
            "parents={z.name: backend_for(z) for z in s.parent_zones}; "
            "print(sweep_once(s, st, parents))",
        ])
        status, check = http("GET", "/v1/check?domain=alice.isthisyou.me")
        if check.get("reason") != "quarantined":
            raise SystemExit(f"expected quarantine, got {check}")
        if parent_has_ds("alice.isthisyou.me"):
            raise SystemExit("expired DS still present in parent")

        readonly = subprocess.check_output(
            ["docker", "inspect", "-f", "{{.HostConfig.ReadonlyRootfs}}", container],
            text=True,
        ).strip()
        if readonly != "true":
            raise SystemExit("container root filesystem is not read-only")
        print("functional tests passed")
    finally:
        logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
        if logs.stdout:
            print(logs.stdout)
        subprocess.run(["docker", "rm", "-f", container], check=False, stdout=subprocess.DEVNULL)
        doh.shutdown()
        knot.terminate()
        try:
            knot.wait(timeout=5)
        except subprocess.TimeoutExpired:
            knot.kill()


if __name__ == "__main__":
    main()
