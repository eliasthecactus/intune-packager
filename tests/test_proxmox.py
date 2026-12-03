"""Proxmox VE runner against a fake Proxmox API (clone, package CD, guest agent, cleanup) and the live view."""
from __future__ import annotations

import asyncio
import time
import zipfile
from pathlib import Path

import pytest

from app.runners import Live, RunnerContext, proxmox
from app.runners.proxmox import ProxmoxRunner, parse_templates, vm_name
from app.store import Store, load_fernet
from app.testing import TestManager
from tests.fake_proxmox import PNG, FakeProxmox
from tests.test_runners import _job

VALUES = {"api_url": "https://pve01.lab.local:8006", "token_id": "ipr-packager@pve!packager", "token_secret": "secret-uuid",
          "tls": "ca", "node": "pve01", "templates": "win11-bare = 9000  Windows 11, nothing extra",
          "pool": "intune-packager", "iso_storage": "local", "bridge": "vmbr9", "parallel": 2}


@pytest.fixture
def fake(monkeypatch):
    fake = FakeProxmox()
    monkeypatch.setattr(proxmox, "TRANSPORT", fake.transport())
    monkeypatch.setattr(proxmox, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(proxmox, "TASK_POLL_SECONDS", 0.01)
    return fake


def _runner(tmp_path: Path, **override):
    plugin = ProxmoxRunner()
    config, secrets, problems = plugin.split_config({**VALUES, **override})
    assert not problems, problems
    store = Store(tmp_path / "db.sqlite", load_fernet("k", tmp_path))
    r = store.create_runner("proxmox", "pve01", config, secrets, None)
    ctx = lambda: RunnerContext(store.get_runner(r["id"], with_secrets=True),  # noqa: E731
                                lambda keys: store.update_runner(r["id"], host_keys=keys))
    return plugin, store, r, ctx


def test_config_validation_and_setup_script(tmp_path: Path):
    plugin = ProxmoxRunner()
    _c, _s, problems = plugin.split_config({**VALUES, "api_url": "http://pve", "token_id": "root", "templates": "win11 9000"})
    assert any("https://" in p for p in problems) and any("user@realm!name" in p for p in problems)
    assert any("cannot read the template line" in p for p in problems)
    assert parse_templates("# comment\nwin11-bare = 9000  bare\nwin11-rt: 9001") == [
        {"name": "win11-bare", "vmid": 9000, "description": "bare"}, {"name": "win11-rt", "vmid": 9001, "description": ""}]
    assert vm_name("Ab_c-123") == "ipr-ab-c-123"
    _p, _st, _r, ctx = _runner(tmp_path, templates="a = 9000\nb = 9001")
    script = plugin.setup_script(ctx())
    assert "TEMPLATES='9000 9001'" in script
    assert "POOL='intune-packager'" in script and "pveum user token add" in script and "@@" not in script
    d = plugin.describe()
    assert d["uses_ssh_key"] is False and d["has_setup_script"] and d["setup_info"]["ext"] == "sh"


def test_check_lists_templates_and_problems(tmp_path: Path, fake):
    plugin, _store, _r, ctx = _runner(tmp_path)
    res = asyncio.run(plugin.check(ctx()))
    assert res.online, res.message
    assert res.message.startswith("Proxmox VE 8.2.4 · node pve01 · images: win11-bare")
    assert res.capabilities["images"][0] == {"name": "win11-bare", "description": "Windows 11, nothing extra", "vmid": 9000,
                                             "memory_mb": 4096, "cores": 2}
    fake.vms[9000]["template"] = 0
    fake.vms[9000]["agent"] = "0"
    res = asyncio.run(plugin.check(ctx()))
    assert not res.online and "not a template" in res.message and any("guest agent option is off" in w for w in res.warnings)
    (tmp_path / "x").mkdir()
    plugin, _store, _r, ctx = _runner(tmp_path / "x", token_secret="wrong")
    res = asyncio.run(plugin.check(ctx()))
    assert not res.online and "rejected the API token" in res.message
    (tmp_path / "y").mkdir()
    plugin, _store, _r, ctx = _runner(tmp_path / "y", token_secret="")  # saved without secret to get the setup script
    assert "PVE_USER='ipr-packager@pve'" in plugin.setup_script(ctx())
    res = asyncio.run(plugin.check(ctx()))
    assert not res.online and "No API token secret yet" in res.message


def test_full_run_through_manager(tmp_path: Path, fake):
    plugin, store, r, ctx = _runner(tmp_path)

    async def scenario():
        await plugin.check(ctx())
        manager = TestManager(store)
        job = _job(tmp_path)
        run = manager.start(job, r["id"], image="win11-bare")
        run.watched_until = time.time() + 60  # someone looks at the live view
        t0 = time.monotonic()
        while manager._tasks:
            await asyncio.sleep(0.02)
            assert time.monotonic() - t0 < 30, run.events
        return run, job

    run, job = asyncio.run(scenario())
    assert run.status == "passed", (run.error, run.events)
    msgs = [e["msg"] for e in run.events]
    assert "Building the package CD" in msgs and any(m.startswith("Cloning template 9000 (win11-bare)") for m in msgs)
    assert any(m.startswith("Windows is up after") and "Windows 11 Enterprise" in m for m in msgs)
    assert run.result["vm_image"] == "win11-bare" and run.result["screenshots"] == ["screenshot-01.png"]
    assert fake.cd_files == ["Invoke-PackageTest.ps1", "ipr-run.txt", "package.zip", "spec.json"]
    clone = [c for c in fake.calls if c.endswith("/clone")]
    assert clone == ["POST /nodes/pve01/qemu/9000/clone"]
    assert set(fake.vms) == {9000} and not fake.isos and not fake.running  # clone and ISO deleted
    shots = [c for c in fake.calls if c == "POST /nodes/pve01/qemu/121/agent/exec"]
    assert len(shots) >= 5  # bootstrap, status x2, live screenshot, final screenshot, logs
    logs = zipfile.ZipFile(job.dir / "tests" / f"01-{run.id}" / "logs.zip").namelist()
    assert "screenshots/screenshot-01.png" in logs and "logs/setup.log" in logs
    assert run.screen is None  # the live picture is dropped after the test


def test_clone_settings_and_restart(tmp_path: Path, fake):
    fake.mode = "reboot"
    plugin, _store, _r, ctx = _runner(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    pkg = tmp_path / "package.zip"
    with zipfile.ZipFile(pkg, "w") as zf:
        zf.writestr("install.ps1", "x")
    events: list[str] = []
    seen = {}
    orig = fake.route_vm

    def spy(m, vmid, sub, body, q):
        if sub == "/config" and m == "PUT" and "tags" in body:
            seen.update(body)
        return orig(m, vmid, sub, body, q)

    fake.route_vm = spy
    result = asyncio.run(plugin.run_test(ctx(), "run-abc1", {"install_command": "x", "max_install_minutes": 5},
                                         pkg, out, events.append))
    assert result["passed"] is True
    assert seen["ide2"] == "local:iso/ipr-run-abc1.iso,media=cdrom" and seen["tags"] == "intune-packager"
    assert "bridge=vmbr9" in seen["net0"] and "BC:24:11" in seen["net0"]
    assert sum("does not answer" in e for e in events) == 1 and any(e.startswith("Windows answers again") for e in events)


def test_errors_clean_up(tmp_path: Path, fake):
    fake.mode = "forbidden"
    plugin, _store, _r, ctx = _runner(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    pkg = tmp_path / "p.zip"
    pkg.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    with pytest.raises(proxmox.RunnerError, match="Permission check failed"):
        asyncio.run(plugin.run_test(ctx(), "run-err1", {}, pkg, out, lambda m: None))
    assert not fake.isos  # the uploaded CD is removed again


def test_keep_failed_vm(tmp_path: Path, fake):
    fake.mode = "fail"
    plugin, _store, _r, ctx = _runner(tmp_path, keep_failed=True)
    out = tmp_path / "out"
    out.mkdir()
    pkg = tmp_path / "p.zip"
    pkg.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    events: list[str] = []
    result = asyncio.run(plugin.run_test(ctx(), "run-fail", {}, pkg, out, events.append))
    assert result["passed"] is False
    kept = [v for v in fake.vms if v != 9000]
    assert len(kept) == 1 and fake.vms[kept[0]]["ide2"] == "none,media=cdrom" and not fake.isos
    assert any(e.startswith(f"Kept VM {kept[0]}") for e in events)


def test_live_view_rate_and_validation():
    class Run:
        watched_until = 0.0
        screen = None
        screen_time = None

    run = Run()
    live = Live(run)
    assert not live.wanted()  # nobody watches
    run.watched_until = time.time() + 30
    assert live.wanted()
    live.put(b"not a png")
    assert run.screen is None and not live.wanted()  # an attempt waits for the next interval
    live._last = 0
    live.put(PNG)
    assert run.screen == PNG and run.screen_time
