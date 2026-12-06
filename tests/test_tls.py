"""Self-signed HTTPS certificate: created on first start, valid 2 years, renewed before it expires, hot-reloaded."""
from __future__ import annotations

import asyncio
import datetime as dt
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest

from app import tls
from app.tls import Tls, default_hostnames, load_cert, needs_renewal

NOW = dt.datetime(2026, 12, 6, 12, 0, tzinfo=dt.timezone.utc)


def _tls(tmp_path: Path, names: str = "") -> Tls:
    return Tls("self-signed", tmp_path / "tls" / "cert.pem", tmp_path / "tls" / "key.pem", default_hostnames(names))


def test_creates_two_year_certificate(tmp_path: Path):
    t = _tls(tmp_path, "packager.lab.local, 10.0.0.5")
    assert t.ensure(NOW) is True
    cert = load_cert(t.cert_path)
    assert cert.not_valid_after_utc - NOW == dt.timedelta(days=730)
    sans = tls._san_set(cert)
    assert sans == {"packager.lab.local", "10.0.0.5", "localhost", "127.0.0.1", "::1"}
    assert oct(t.key_path.stat().st_mode & 0o777) == "0o600"
    assert t.ensure(NOW) is False  # still valid: nothing to do
    assert t.ensure(NOW + dt.timedelta(days=699)) is False  # 31 days left


def test_renews_before_expiry_and_keeps_key(tmp_path: Path):
    t = _tls(tmp_path)
    t.ensure(NOW)
    key = t.key_path.read_bytes()
    first = load_cert(t.cert_path)
    later = NOW + dt.timedelta(days=701)  # 29 days left
    assert "expires" in needs_renewal(first, t.hostnames, later)
    assert t.ensure(later) is True
    second = load_cert(t.cert_path)
    assert second.serial_number != first.serial_number
    assert second.not_valid_after_utc - later == dt.timedelta(days=730)
    assert t.key_path.read_bytes() == key


def test_new_hostnames_force_a_new_certificate(tmp_path: Path):
    _tls(tmp_path).ensure(NOW)
    t = _tls(tmp_path, "packager.example.com")
    assert needs_renewal(load_cert(t.cert_path), t.hostnames, NOW) == "the host names changed"
    assert t.ensure(NOW) is True


def test_refresh_loads_renewed_certificate_into_running_server(tmp_path: Path):
    t = _tls(tmp_path)
    t.ensure(NOW - dt.timedelta(days=705))  # created long ago: 25 days left today
    old = load_cert(t.cert_path)
    # build_context would renew right away (it calls ensure with the real clock), so prepare the context by hand
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(t.cert_path, t.key_path)
    t.context, t._stamp = ctx, t._file_stamp()

    async def scenario():
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=ctx)
        port = server.sockets[0].getsockname()[1]

        def served() -> bytes:
            client = ssl.create_default_context()
            client.check_hostname, client.verify_mode = False, ssl.CERT_NONE
            with socket.create_connection(("127.0.0.1", port)) as raw, client.wrap_socket(raw) as s:
                return s.getpeercert(binary_form=True)

        before = await asyncio.to_thread(served)
        assert t.refresh() is True  # renewed (25 days left) and loaded without restarting the server
        after = await asyncio.to_thread(served)
        server.close()
        return before, after

    before, after = asyncio.run(scenario())
    new = load_cert(t.cert_path)
    assert before == old.public_bytes(tls.serialization.Encoding.DER)
    assert after == new.public_bytes(tls.serialization.Encoding.DER) and new.serial_number != old.serial_number
    assert t.refresh() is False  # nothing changed since


def test_env_modes(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("TLS", "off")
    assert Tls.from_env(tmp_path) is None
    monkeypatch.setenv("TLS", "self-signed")
    monkeypatch.setenv("TLS_HOSTNAMES", "a.example, 192.168.1.9")
    t = Tls.from_env(tmp_path)
    assert t.mode == "self-signed" and t.cert_path == tmp_path / "tls" / "cert.pem"
    assert t.hostnames[:2] == ["a.example", "192.168.1.9"]
    monkeypatch.setenv("TLS_CERT_FILE", str(tmp_path / "c.pem"))
    with pytest.raises(SystemExit):
        Tls.from_env(tmp_path)
    monkeypatch.setenv("TLS_KEY_FILE", str(tmp_path / "k.pem"))
    assert Tls.from_env(tmp_path).mode == "files"
    monkeypatch.delenv("TLS_CERT_FILE")
    monkeypatch.delenv("TLS_KEY_FILE")
    monkeypatch.setenv("TLS", "maybe")
    with pytest.raises(SystemExit):
        Tls.from_env(tmp_path)


def test_server_starts_with_https_and_healthcheck(tmp_path: Path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {"PATH": "/usr/bin:/bin", "DATA_DIR": str(tmp_path), "PORT": str(port), "HOST": "127.0.0.1",
           "OPENROUTER_API_KEY": "test", "TLS_HOSTNAMES": "packager.test"}
    root = Path(__file__).resolve().parent.parent
    proc = subprocess.Popen([sys.executable, "-m", "app.serve"], cwd=root, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        health = 1
        for _ in range(60):
            health = subprocess.run([sys.executable, "-m", "app.serve", "--health"], cwd=root, env=env).returncode
            if health == 0:
                break
            time.sleep(0.25)
        assert health == 0
        pem = ssl.get_server_certificate(("127.0.0.1", port))
        cert = tls.x509.load_pem_x509_certificate(pem.encode())
        assert "packager.test" in tls._san_set(cert)
        assert (tmp_path / "tls" / "cert.pem").read_text() == pem.replace("\r", "")
    finally:
        proc.terminate()
        out = proc.communicate(timeout=10)[0]
    assert "Created a self-signed certificate (no certificate yet)" in out
    assert "Uvicorn running on https://" in out


def test_unwritable_data_dir_gives_a_clear_message(tmp_path: Path):
    data = tmp_path / "data"
    data.mkdir()
    data.chmod(0o555)  # like a bind mount owned by root
    env = {"PATH": "/usr/bin:/bin", "DATA_DIR": str(data), "PORT": "1", "OPENROUTER_API_KEY": "test"}
    root = Path(__file__).resolve().parent.parent
    try:
        res = subprocess.run([sys.executable, "-m", "app.serve"], cwd=root, env=env, capture_output=True, text=True,
                             timeout=30)
    finally:
        data.chmod(0o755)
    assert res.returncode == 1
    assert "Cannot write the HTTPS certificate" in res.stderr and "chown -R" in res.stderr
    assert "Traceback" not in res.stderr
