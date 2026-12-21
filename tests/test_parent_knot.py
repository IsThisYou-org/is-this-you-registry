"""Publish a delegation to a real local Knot primary."""

from __future__ import annotations

import shutil
import socket
import subprocess
import time

import pytest

from registry.config import ParentZone
from registry.parent import KnotParent

pytestmark = pytest.mark.skipif(shutil.which("knotc") is None or shutil.which("knotd") is None,
                                reason="Knot DNS is not installed")


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_knot_publish_and_remove(tmp_path):
    port = _free_port()
    rundir = tmp_path / "run"
    rundir.mkdir()
    zone_file = tmp_path / "isthisyou.me.zone"
    zone_file.write_text(
        "isthisyou.me. 300 IN SOA ns1.isthisyou.me. hostmaster.isthisyou.me. 1 3600 600 864000 60\n"
        "isthisyou.me. 300 IN NS ns1.isthisyou.me.\n"
        "ns1.isthisyou.me. 300 IN A 127.0.0.1\n",
        encoding="utf-8",
    )
    conf = tmp_path / "knot.conf"
    conf.write_text(
        f"""
server:
    rundir: "{rundir}"
    listen: 127.0.0.1@{port}
database:
    storage: "{tmp_path}"
zone:
  - domain: isthisyou.me
    file: "{zone_file}"
""",
        encoding="utf-8",
    )
    proc = subprocess.Popen(["knotd", "-c", str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        socket_path = rundir / "knot.sock"
        for _ in range(50):
            if socket_path.exists():
                break
            time.sleep(0.1)
        else:
            err = proc.stderr.read().decode() if proc.stderr else ""
            raise AssertionError(f"knotd did not start: {err}")
        zone = ParentZone(
            name="isthisyou.me",
            parent_ns=("ns1.isthisyou.me", ),
            knot_socket=str(socket_path),
        )
        backend = KnotParent(zone)
        ds = [
            "12345 13 2 " + "AA" * 32,
            "12345 13 4 " + "BB" * 48,
        ]
        backend.publish("alice.isthisyou.me", ["ns1.host-a.example", "ns2.host-a.example"], ds)
        listed = subprocess.check_output(["knotc", "-s", str(socket_path), "zone-read", "isthisyou.me"], text=True)
        assert "12345" in listed
        assert "alice.isthisyou.me" in listed
        backend.remove("alice.isthisyou.me")
        listed = subprocess.check_output(["knotc", "-s", str(socket_path), "zone-read", "isthisyou.me"], text=True)
        assert "alice.isthisyou.me" not in listed
        assert "12345" not in listed
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        if proc.stderr:
            proc.stderr.close()
