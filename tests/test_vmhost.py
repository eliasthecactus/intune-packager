"""Linux VM host runner: the ip-vmhost helper with a fake QEMU, the forced-command SSH path and the plugin."""
from __future__ import annotations

import asyncio
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import asyncssh
import pytest

from app.runners import RunnerContext, ssh
from app.runners.vmhost import HELPER, VmHostRunner, helper_version
from app.store import Store, load_fernet
from app.testing import TestManager

FAKE = Path(__file__).parent / "fake_qemu.py"


def load_helper():
    loader = importlib.machinery.SourceFileLoader("ip_vmhost", str(HELPER))
    spec = importlib.util.spec_from_loader("ip_vmhost", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture
def host(tmp_path: Path):
    """A fake VM host: wrappers for qemu, qemu-img and xorriso, a config file and an imported image."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("qemu-system-x86_64", "qemu-img", "xorriso"):
        w = bin_dir / tool
        w.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE}" {tool} "$@"\n')
        w.chmod(0o755)
    code = tmp_path / "OVMF_CODE_4M.fd"
    code.write_bytes(b"code")
    data = tmp_path / "data"
    data.mkdir()
    cfg = {"data_dir": str(data), "bridge": "", "accel": "tcg", "max_parallel": 1, "reserve_memory_mb": 0,
           "qemu": str(bin_dir / "qemu-system-x86_64"), "qemu_img": str(bin_dir / "qemu-img"),
           "iso_tool": str(bin_dir / "xorriso"), "ovmf_code": str(code), "poll_seconds": 0.05, "boot_timeout_minutes": 0.05}
    (tmp_path / "ip-vmhost.json").write_text(json.dumps(cfg))
    env = {**os.environ, "IP_VMHOST_CONFIG": str(tmp_path / "ip-vmhost.json"), "FAKE_QEMU_LOG": str(tmp_path / "qemu.json")}

    def run(*args, input: bytes | None = None, extra_env=None, check=True):
        res = subprocess.run([sys.executable, str(HELPER), *args], env={**env, **(extra_env or {})}, input=input,
                             capture_output=True, timeout=60)
        if check and res.returncode != 0:
            raise AssertionError(res.stderr.decode() + res.stdout.decode())
        return res

    disk = tmp_path / "win.qcow2"
    disk.write_bytes(b"disk")
    varsf = tmp_path / "efivars.fd"
    varsf.write_bytes(b"vars")
    run("image", "import", "win11-bare", str(disk), "--vars", str(varsf), "--firmware-code", str(code),
        "--memory", "1024", "--description", "test image")
    return {"run": run, "env": env, "data": data, "tmp": tmp_path, "cfg": cfg}


def j(res) -> dict:
    return json.loads(res.stdout.decode().strip().splitlines()[-1])


# ------------------------------------------------------------------ helper
def test_helper_info_lists_image(host):
    info = j(host["run"]("info"))
    assert info["version"] == helper_version()
    assert [i["name"] for i in info["images"]] == ["win11-bare"]
    img = info["images"][0]
    assert img["firmware"] == "uefi" and img["memory_mb"] == 1024 and img["description"] == "test image"
    assert info["problems"] == [] and any("no network" in w for w in info["warnings"])
    disk = host["data"] / "images" / "win11-bare" / "disk.qcow2"
    assert not os.access(disk, os.W_OK)  # golden images are read-only
    assert "win11-bare" in host["run"]("doctor").stdout.decode()


def test_forced_command_only_allows_helper_commands(host):
    def ssh_cmd(command, input=b""):
        res = host["run"]("ssh", input=input, extra_env={"SSH_ORIGINAL_COMMAND": command}, check=False)
        return res.returncode, (j(res) if res.stdout.strip() else {})
    assert ssh_cmd("rm -rf /")[1]["error"].startswith("this key may only run ip-vmhost commands")
    assert ssh_cmd("ip-vmhost image import x /etc/shadow")[0] == 2
    assert "invalid run id" in ssh_cmd("ip-vmhost upload ../../etc spec.json 2")[1]["error"]
    assert "unexpected file" in ssh_cmd("ip-vmhost upload run1234 evil.sh 2")[1]["error"]
    assert "more data" in ssh_cmd("ip-vmhost upload run1234 spec.json 2", b"abc")[1]["error"]
    assert ssh_cmd("ip-vmhost upload run1234 spec.json 3", b"abc") == (0, {"uploaded": "spec.json", "size": 3})
    code, _ = ssh_cmd("ip-vmhost download run1234 ../in/spec.json")
    assert code == 2
    assert "not found" in ssh_cmd("ip-vmhost start run1234 nope")[1]["error"]
    assert "was not uploaded" in ssh_cmd("ip-vmhost start run1234 win11-bare")[1]["error"]
    assert ssh_cmd("ip-vmhost version")[1] == {"version": helper_version()}


def _upload_all(host, run_id: str, mode_env=None):
    for name, content in (("Invoke-PackageTest.ps1", b"# harness"), ("spec.json", b'{"max_install_minutes": 5}'),
                          ("package.zip", b"PK")):
        host["run"]("upload", run_id, name, str(len(content)), input=content)
    return j(host["run"]("start", run_id, "win11-bare", extra_env=mode_env))


def _wait(host, run_id: str) -> dict:
    deadline = time.time() + 60
    while time.time() < deadline:
        st = j(host["run"]("status", run_id, "0"))
        if st["state"] not in ("queued", "running"):
            return st
        time.sleep(0.2)
    raise AssertionError("run did not finish")


def test_run_without_guest_agent_fails_with_screenshot(host, monkeypatch):
    monkeypatch.setenv("FAKE_QEMU_MODE", "noboot")
    host["env"]["FAKE_QEMU_MODE"] = "noboot"
    assert _upload_all(host, "noboot01")["started"]
    st = _wait(host, "noboot01")
    assert st["state"] == "failed" and "guest agent" in st["error"]
    assert st["files"] == ["screenshot-01.png"]
    assert not (host["data"] / "runs" / "noboot01" / "vm" / "overlay.qcow2").exists()  # VM disk removed
    assert host["run"]("download", "noboot01", "screenshot-01.png").stdout.startswith(b"\x89PNG")
    assert j(host["run"]("cleanup", "noboot01")) == {"cleaned": True}
    assert not (host["data"] / "runs" / "noboot01").exists()


def test_windows_restart_during_the_test(host, monkeypatch):
    """The guest agent goes away while Windows restarts; the worker waits quietly and gets the result after."""
    monkeypatch.setenv("FAKE_QEMU_MODE", "reboot")
    host["env"]["FAKE_QEMU_MODE"] = "reboot"
    assert _upload_all(host, "reboot01")["started"]
    st = _wait(host, "reboot01")
    assert st["state"] == "done", st
    progress = j(host["run"]("status", "reboot01", "0"))["progress"]
    text = "\n".join(progress)
    assert "Restarting Windows" in text
    assert sum("does not answer" in line for line in progress) == 1
    assert any(line.startswith("Windows answers again") for line in progress)
    assert "result.json" in st["files"]


def test_start_refuses_when_slots_are_full(host):
    busy = host["data"] / "runs" / "other001"
    busy.mkdir(parents=True)
    (busy / "state.json").write_text(json.dumps({"state": "running", "pid": os.getpid(), "image": "win11-bare"}))
    for name, content in (("Invoke-PackageTest.ps1", b"x"), ("spec.json", b"{}"), ("package.zip", b"PK")):
        host["run"]("upload", "busy0001", name, str(len(content)), input=content)
    res = host["run"]("start", "busy0001", "win11-bare", check=False)
    assert res.returncode == 2 and j(res)["busy"] is True and "slot" in j(res)["error"]
    assert "used by a running test" in host["run"]("image", "remove", "win11-bare", check=False).stderr.decode()


def test_ppm_screenshot_is_converted_to_png():
    mod = load_helper()
    png = mod.ppm_to_png(b"P6\n# comment\n2 1\n255\n" + bytes([255, 0, 0, 0, 255, 0]))
    assert png.startswith(b"\x89PNG\r\n\x1a\n") and b"IHDR" in png and png.endswith(b"IEND\xaeB`\x82")


# ------------------------------------------------------------------ plugin
def test_plugin_validation_and_setup_script(tmp_path: Path):
    plugin = VmHostRunner()
    _c, _s, problems = plugin.split_config({"host": "h", "username": "u", "image": "Win 11", "parallel": 40,
                                            "vm_network": "8.8.8.0/24"})
    assert len(problems) == 3
    config, _s, problems = plugin.split_config({"host": "kvm01", "username": "ipr-vmhost", "image": "win11-bare",
                                                "parallel": 2, "vm_network": "10.77.3.0/24"})
    assert problems == [] and plugin.slots(config) == 2
    _priv, pub = ssh.generate_keypair("t")
    script = plugin.setup_script(RunnerContext({"id": "x", "name": "Lab 'KVM'", "config": config, "public_key": pub},
                                               lambda k: None))
    assert pub in script and "NET='10.77.3'" in script and "MAX_PARALLEL=2" in script
    assert 'restrict,command=\\"/usr/local/bin/ip-vmhost ssh\\"' in script
    assert f'VERSION = "{helper_version()}"' in script and "@@" not in script
    if shutil.which("bash"):
        f = tmp_path / "setup.sh"
        f.write_text(script)
        assert subprocess.run(["bash", "-n", str(f)], capture_output=True).returncode == 0
        # the embedded helper is byte-identical to the shipped one
        body = script.split("<<'IP_VMHOST_EOF'\n", 1)[1].split("\nIP_VMHOST_EOF\n", 1)[0]
        assert body + "\n" == HELPER.read_text()


class ForcedCommandHost:
    """SSH server that runs every command through 'ip-vmhost ssh', like the authorized_keys entry."""

    def __init__(self, env: dict):
        self.env = env
        self.commands: list[str] = []
        self.host_key = asyncssh.generate_private_key("ssh-ed25519")

    async def handle(self, process: asyncssh.SSHServerProcess):
        self.commands.append(process.command or "")
        data = await process.stdin.read()
        proc = await asyncio.create_subprocess_exec(
            sys.executable, str(HELPER), "ssh", env={**self.env, "SSH_ORIGINAL_COMMAND": process.command or ""},
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await proc.communicate(data)
        process.stdout.write(out)
        process.stderr.write(err)
        process.exit(proc.returncode)

    async def start(self, client_public_key: str) -> int:
        self.server = await asyncssh.create_server(
            asyncssh.SSHServer, "127.0.0.1", 0, server_host_keys=[self.host_key], encoding=None,
            authorized_client_keys=asyncssh.import_authorized_keys(client_public_key), process_factory=self.handle)
        return self.server.sockets[0].getsockname()[1]


def _job(tmp_path: Path):
    from types import SimpleNamespace
    jdir = tmp_path / "job"
    (jdir / "source").mkdir(parents=True)
    (jdir / "source" / "setup.msi").write_bytes(b"msi")
    zip_path = jdir / "output" / "Acme.zip"
    zip_path.parent.mkdir(parents=True)
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("Acme/README.md", "# Acme")
    result = {"feasible": True, "app": {"name": "Acme"}, "install_command": "msiexec /i setup.msi /qn",
              "uninstall_command": "msiexec /x {X} /qn", "max_install_minutes": 5,
              "detection_rules": [{"type": "msi", "product_code": "{X}"}]}
    return SimpleNamespace(id="j" * 32, dir=jdir, mode="app", status="done", zip_path=zip_path, tests=[],
                           ui={"feasible": True, "result": result, "folder": "Acme"})


def test_full_run_through_manager_and_forced_command(host, monkeypatch):
    monkeypatch.setattr("app.runners.vmhost.POLL_SECONDS", 0.05)
    host["env"]["FAKE_QEMU_RUNNING_POLLS"] = "10"  # the install runs ~0.5 s, time for a live screenshot
    live_pngs: list[bytes] = []
    monkeypatch.setattr("app.runners.base.Live.put", lambda self, png: live_pngs.append(png))
    tmp = host["tmp"]

    async def scenario():
        priv, pub = ssh.generate_keypair("t")
        fake = ForcedCommandHost(host["env"])
        port = await fake.start(pub)
        plugin = VmHostRunner()
        config, _s, problems = plugin.split_config({"host": "127.0.0.1", "port": port, "username": "ipr-vmhost",
                                                    "image": "win11-bare", "parallel": 1})
        assert not problems
        store = Store(tmp / "db.sqlite", load_fernet("k", tmp))
        r = store.create_runner("vmhost", "kvm01", config, {"private_key": priv}, pub)
        check = await plugin.check(RunnerContext(store.get_runner(r["id"], with_secrets=True),
                                                 lambda keys: store.update_runner(r["id"], host_keys=keys)))
        manager = TestManager(store)
        job = _job(tmp)
        run = manager.start(job, r["id"], image="win11-bare")
        run.watched_until = time.time() + 60  # live view open
        t0 = time.monotonic()
        while manager._tasks:
            await asyncio.sleep(0.05)
            assert time.monotonic() - t0 < 30, run.events
        fake.server.close()
        return check, run, job, fake

    check, run, job, fake = asyncio.run(scenario())
    assert check.online, check.message
    assert "images: win11-bare" in check.message
    assert run.status == "passed", (run.error, run.events)
    msgs = [e["msg"] for e in run.events]
    assert any(m.startswith("Windows is up after") and "Windows 11 Enterprise Evaluation" in m for m in msgs)
    assert any(m.startswith("Running the install as SYSTEM") for m in msgs) and "Test passed" in msgs
    assert run.result["vm_image"] == "win11-bare" and run.result["screenshots"] == ["screenshot-01.png"]
    assert "win11-bare" in run.report
    qemu = json.loads((tmp / "qemu.json").read_text())
    assert qemu["cd_files"] == ["Invoke-PackageTest.ps1", "ipr-run.txt", "package.zip", "spec.json"]
    assert qemu["label"] == "IPRTEST"
    args = " ".join(qemu["args"])
    assert "if=pflash" in args and "guest_agent" in args and "-netdev" not in args and "-m 1024" in args
    logs = zipfile.ZipFile(job.dir / "tests" / f"01-{run.id}" / "logs.zip").namelist()
    assert "screenshots/screenshot-01.png" in logs
    assert not any((host["data"] / "runs").iterdir())  # cleaned up on the host
    assert all(c.startswith("ip-vmhost ") for c in fake.commands)
    assert any(c.startswith("ip-vmhost screen ") for c in fake.commands)  # live view: QMP screendump on demand
    assert live_pngs and live_pngs[0].startswith(b"\x89PNG")


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh not installed")
def test_powershell_parts_parse(tmp_path: Path):
    """The in-VM bootstrap of ip-vmhost and the image setup script are valid PowerShell."""
    boot = tmp_path / "bootstrap.ps1"
    boot.write_text(load_helper().BOOTSTRAP.replace("@RUN@", "abcd1234"))
    setup = Path(__file__).parent.parent / "vmhost" / "packer" / "setup.ps1"
    for f in (boot, setup):
        res = subprocess.run(["pwsh", "-NoProfile", "-Command",
                              f"$e=$null; [System.Management.Automation.Language.Parser]::ParseFile('{f}',[ref]$null,[ref]$e)"
                              " | Out-Null; $e.Count"], capture_output=True, text=True, timeout=60)
        assert res.stdout.strip() == "0", (f.name, res.stdout, res.stderr)
