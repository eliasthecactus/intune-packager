"""Runner store, plugin config, API and the Windows runner against a fake SSH "Windows" machine."""
import asyncio
import base64
import dataclasses
import json
import re
import zipfile
from pathlib import Path
from types import SimpleNamespace

import asyncssh
import pytest
from fastapi.testclient import TestClient

from app import main, runners
from app.runners import RunnerContext, RunnerError, ssh
from app.runners.windows import WindowsMachineRunner
from app.store import Store, load_fernet
from app.testing import TestManager, build_spec, check_testable, render_report


# ------------------------------------------------------------------ store
def test_store_encrypts_secrets(tmp_path: Path):
    store = Store(tmp_path / "db.sqlite", load_fernet("k1", tmp_path))
    r = store.create_runner("windows", "pc", {"host": "h"}, {"private_key": "TOPSECRET"}, "ssh-ed25519 AAA")
    assert b"TOPSECRET" not in (tmp_path / "db.sqlite").read_bytes()
    assert store.get_runner(r["id"], with_secrets=True)["secrets"] == {"private_key": "TOPSECRET"}
    assert "secrets" not in store.get_runner(r["id"])
    other = Store(tmp_path / "db.sqlite", load_fernet("another key", tmp_path))
    assert other.get_runner(r["id"], with_secrets=True)["secrets"] == {}  # wrong key: nothing leaks, nothing crashes


def test_key_file_is_created_once(tmp_path: Path):
    f1 = load_fernet(None, tmp_path)
    token = f1.encrypt(b"x")
    assert (tmp_path / "secret.key").stat().st_mode & 0o777 == 0o600
    assert load_fernet(None, tmp_path).decrypt(token) == b"x"


# ----------------------------------------------------------------- config
def test_split_config_validation_and_secret_keeping():
    p = WindowsMachineRunner()
    config, secrets, problems = p.split_config({"host": "", "reset_mode": "ssh"})
    assert "Host is required" in problems and "Hypervisor host is required" in problems
    config, secrets, problems = p.split_config({"host": "pc1", "password": "pw", "reset_mode": "none"})
    assert problems == [] and secrets == {"password": "pw"} and "password" not in config and config["port"] == 22
    # editing without retyping the password keeps it; the generated key is never touched
    _, secrets2, _ = p.split_config({"host": "pc1"}, {"password": "pw", "private_key": "K"})
    assert secrets2 == {"password": "pw", "private_key": "K"}
    _, secrets3, _ = p.split_config({"host": "pc1", "password__clear": True}, secrets2)
    assert secrets3 == {"private_key": "K"}
    assert p.split_config({"host": "pc1", "reset_mode": "bogus"})[2] == ["Reset before each test: invalid choice"]


def test_setup_script_contains_key_and_escapes():
    ctx = RunnerContext({"id": "x", "name": "Bob's PC", "config": {"username": "ipr-runner", "allow_from": "10.0.0.5"},
                         "public_key": "ssh-ed25519 AAAAkey intune-packager/x"}, lambda _k: None)
    script = WindowsMachineRunner().setup_script(ctx)
    assert "$PublicKey  = 'ssh-ed25519 AAAAkey intune-packager/x'" in script
    assert "Bob''s PC" in script and "'10.0.0.5'" in script and "S-1-5-32-544" in script
    assert "{" in script and "{{" not in script  # format braces resolved


# -------------------------------------------------------------------- API
@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(main, "settings", dataclasses.replace(main.settings, data_dir=tmp_path, admin_key="adm",
                                                              shared_key=None, secret_key="s"))
    with TestClient(main.app) as c:
        yield c


def test_runner_api_requires_admin_and_hides_secrets(client: TestClient):
    assert client.get("/api/runners").status_code == 403
    assert client.post("/api/admin/login", json={"key": "wrong"}).status_code == 401
    assert client.post("/api/admin/login", json={"key": "adm"}).status_code == 200
    types = client.get("/api/runner-types").json()
    assert [t["type"] for t in types] == ["windows", "vmhost", "proxmox"]
    res = client.post("/api/runners", json={"type": "windows", "name": "pkg-test-01",
                                            "values": {"host": "10.0.0.9", "password": "pw"}})
    assert res.status_code == 200, res.text
    r = res.json()
    assert r["public_key"].startswith("ssh-ed25519 ") and r["secrets_set"] == ["password"]
    assert "pw" not in res.text and "PRIVATE" not in res.text
    script = client.get(f"/api/runners/{r['id']}/setup-script").text
    assert r["public_key"] in script
    upd = client.put(f"/api/runners/{r['id']}", json={"name": "renamed", "values": {"host": "10.0.0.10"}}).json()
    assert upd["name"] == "renamed" and upd["config"]["host"] == "10.0.0.10" and upd["secrets_set"] == ["password"]
    assert client.post("/api/runners", json={"type": "nope", "name": "x"}).status_code == 400
    picks = client.get("/api/test-runners").json()
    assert picks[0]["name"] == "renamed" and "config" not in picks[0]
    assert client.delete(f"/api/runners/{r['id']}").json() == {"ok": True}
    assert client.get("/api/runners").json() == []


# ------------------------------------------------- fake Windows over SSH
CLIXML_PROGRESS = ('#< CLIXML\r\n<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
                   '<Obj S="progress" RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T>'
                   '<T>System.Object</T></TN><MS><I64 N="SourceId">1</I64><PR N="Record"><AV>Preparing modules for '
                   'first use.</AV><AI>0</AI><Nil /><PI>-1</PI><PC>-1</PC><T>Completed</T><SR>-1</SR><SD> </SD></PR>'
                   '</MS></Obj></Objs>')
CLIXML_ERROR = ('#< CLIXML\r\n<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
                '<S S="Error">New-Item : Access to the path &apos;C:\\ProgramData\\IntunePackagerRunner&apos; is '
                'denied._x000D__x000A_</S><S S="Error">    + FullyQualifiedErrorId : '
                'NewItemUnauthorizedAccessError_x000D__x000A_</S></Objs>')


def test_readable_stderr():
    assert ssh.readable_stderr("plain error") == "plain error"
    assert ssh.readable_stderr(CLIXML_PROGRESS) == ""
    text = ssh.readable_stderr(CLIXML_PROGRESS + "\r\n" + CLIXML_ERROR)
    assert text == ("New-Item : Access to the path 'C:\\ProgramData\\IntunePackagerRunner' is denied.\n"
                    "    + FullyQualifiedErrorId : NewItemUnauthorizedAccessError")
    assert ssh.readable_stderr(CLIXML_ERROR[:150]) == ""  # cut off: no raw XML in messages


class FakeWindows:
    """An SSH server that answers like a Windows runner (commands are recognised, not executed)."""

    def __init__(self, root: Path, passed: bool = True, noisy: bool = False, deny: bool = False):
        self.root = root
        self.passed = passed
        self.noisy = noisy  # progress records on stderr and exit code 1, like a PowerShell default shell
        self.deny = deny  # the run folder cannot be created
        self.commands: list[str] = []
        self.host_key = asyncssh.generate_private_key("ssh-ed25519")

    def local(self, windows_path: str) -> Path:
        return self.root / windows_path.replace("\\", "/")

    async def handle(self, process: asyncssh.SSHServerProcess):
        cmd = process.command or ""
        self.commands.append(cmd)
        m = re.search(r"-EncodedCommand (\S+)", cmd)
        script = base64.b64decode(m.group(1)).decode("utf-16-le") if m else ""
        out = ""
        if "Win32_OperatingSystem" in script:
            out = json.dumps({"os": "Microsoft Windows 11 Enterprise", "display_version": "24H2", "build": "26100.2605",
                              "architecture": "AMD64", "is_admin": True, "free_disk_gb": 40, "mdm_enrolled": False})
        elif "New-Item" in script:
            assert script.startswith("$ProgressPreference = 'SilentlyContinue'")
            if self.deny:
                process.stderr.write(CLIXML_PROGRESS + "\r\n" + CLIXML_ERROR + "\r\n")
                out = '{"ok":false}'
            else:
                self.local(re.search(r"-Path '([^']+)'", script).group(1)).mkdir(parents=True, exist_ok=True)
                out = '{"ok":true}'
        elif "-Action start" in cmd:
            run_dir = self.local(re.search(r'-RunDir "([^"]+)"', cmd).group(1))
            spec = json.loads((run_dir / "spec.json").read_text())
            assert (run_dir / "package.zip").is_file() and (run_dir / "Invoke-PackageTest.ps1").is_file()
            result = {"passed": self.passed, "os": "Windows 11 24H2", "computer": "PKG01", "issues": [] if self.passed else ["boom"],
                      "install": {"command": spec["install_command"], "exit_code": 0, "interpreted": "success", "duration_s": 12},
                      "detection_after_install": {"detected": True, "rules": [{"index": 1, "detail": "ok"}]}}
            (run_dir / "result.json").write_text("\ufeff" + json.dumps(result), encoding="utf-8")
            with zipfile.ZipFile(run_dir / "logs.zip", "w") as zf:
                zf.writestr("install.log", "log")
            out = '{"started":true,"task":"\\\\IntunePackager\\\\Test-x"}'
        elif "-Action status" in cmd:
            out = "#< CLIXML\n" + json.dumps({"state": "done", "progress": ["Installing as SYSTEM", "Test passed"], "next": 2})
        elif "-Action cleanup" in cmd:
            out = '{"cleaned":true}'
        process.stdout.write(out + "\r\n")
        if self.noisy and ("New-Item" in script or "-Action start" in cmd):
            process.stderr.write(CLIXML_PROGRESS + "\r\n")
            process.exit(1)
            return
        process.exit(0)

    async def start(self, client_public_key: str):
        self.server = await asyncssh.create_server(
            asyncssh.SSHServer, "127.0.0.1", 0, server_host_keys=[self.host_key],
            authorized_client_keys=asyncssh.import_authorized_keys(client_public_key),
            process_factory=self.handle, sftp_factory=lambda chan: asyncssh.SFTPServer(chan, chroot=str(self.root)))
        return self.server.sockets[0].getsockname()[1]


def _runner(port: int, private_key: str, public_key: str, host_keys=None) -> dict:
    return {"id": "abcdef123456", "type": "windows", "name": "fake", "public_key": public_key,
            "config": {"host": "127.0.0.1", "port": port, "username": "ipr-runner", "reset_mode": "none"},
            "secrets": {"private_key": private_key}, "host_keys": host_keys or {}}


def test_windows_runner_check_and_host_key_pinning(tmp_path: Path):
    async def scenario():
        priv, pub = ssh.generate_keypair("t")
        fake = FakeWindows(tmp_path)
        port = await fake.start(pub)
        saved = {}
        ctx = RunnerContext(_runner(port, priv, pub), lambda keys: saved.update(keys))
        res = await WindowsMachineRunner().check(ctx)
        assert res.online and "Windows 11 Enterprise 24H2" in res.message
        assert any("No reset configured" in w for w in res.warnings)
        assert list(saved) == [f"127.0.0.1:{port}"]  # pinned on first contact
        assert (await WindowsMachineRunner().check(RunnerContext(_runner(port, priv, pub, saved), lambda k: None))).online
        other = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
        bad = await WindowsMachineRunner().check(RunnerContext(_runner(port, priv, pub, {f"127.0.0.1:{port}": other}), lambda k: None))
        assert not bad.online and "host key" in bad.message
        stranger, _ = ssh.generate_keypair("stranger")
        denied = await WindowsMachineRunner().check(RunnerContext(_runner(port, stranger, pub), lambda k: None))
        assert not denied.online and "refused the login" in denied.message
        fake.server.close()
    asyncio.run(scenario())



def test_ssh_ignores_an_unreadable_home(tmp_path: Path, monkeypatch):
    """In Docker the app runs as a user whose HOME may point to /root: ~/.ssh must not be read at all."""
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh").chmod(0o000)
    monkeypatch.setenv("HOME", str(home))
    try:
        async def scenario():
            priv, pub = ssh.generate_keypair("t")
            fake = FakeWindows(tmp_path / "win")
            port = await fake.start(pub)
            res = await WindowsMachineRunner().check(RunnerContext(_runner(port, priv, pub), lambda k: None))
            fake.server.close()
            return res
        res = asyncio.run(scenario())
    finally:
        (home / ".ssh").chmod(0o755)
    assert res.online, res.message

def _job(tmp_path: Path) -> SimpleNamespace:
    jdir = tmp_path / "job"
    (jdir / "source").mkdir(parents=True)
    (jdir / "source" / "install.ps1").write_text("Write-Output hi")
    zip_path = jdir / "output" / "Acme.zip"
    zip_path.parent.mkdir(parents=True)
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("Acme/README.md", "# Acme")
    result = {"feasible": True, "app": {"name": "Acme"}, "install_command": "powershell.exe -File .\\install.ps1",
              "uninstall_command": "powershell.exe -File .\\uninstall.ps1",
              "detection_rules": [{"type": "file", "path": "C:\\Acme", "file_or_folder": "a.exe", "file_method": "exists"}]}
    return SimpleNamespace(id="j" * 32, dir=jdir, mode="app", status="done", zip_path=zip_path, tests=[],
                           ui={"feasible": True, "result": result, "folder": "Acme"})


def test_full_test_run_through_manager(tmp_path: Path, monkeypatch):
    async def scenario():
        priv, pub = ssh.generate_keypair("t")
        fake = FakeWindows(tmp_path / "win")
        port = await fake.start(pub)
        monkeypatch.setattr("app.runners.windows.POLL_SECONDS", 0.05)
        store = Store(tmp_path / "db.sqlite", load_fernet("k", tmp_path))
        r = store.create_runner("windows", "fake", _runner(port, priv, pub)["config"], {"private_key": priv}, pub)
        manager = TestManager(store)
        job = _job(tmp_path)
        run = manager.start(job, r["id"])
        while manager._tasks:
            await asyncio.sleep(0.05)
        fake.server.close()
        return job, run, fake, store, r
    job, run, fake, store, r = asyncio.run(scenario())
    assert run.status == "passed", (run.error, run.events)
    assert [e["msg"] for e in run.events][-3:] == ["Installing as SYSTEM", "Test passed", "Test passed"][-3:]
    assert any("-Action cleanup" in c for c in fake.commands)
    assert store.get_runner(r["id"])["host_keys"]  # pinned during the test
    names = zipfile.ZipFile(job.zip_path).namelist()
    assert {"Acme/tests/01-fake/report.md", "Acme/tests/01-fake/result.json", "Acme/tests/01-fake/logs.zip"} <= set(names)
    assert "**Passed**" in run.report and not (job.dir / "tests" / f"01-{run.id}" / "package.zip").exists()


def _run_on(tmp_path: Path, monkeypatch, **fake_options):
    async def scenario():
        priv, pub = ssh.generate_keypair("t")
        fake = FakeWindows(tmp_path / "win", **fake_options)
        port = await fake.start(pub)
        monkeypatch.setattr("app.runners.windows.POLL_SECONDS", 0.05)
        store = Store(tmp_path / "db.sqlite", load_fernet("k", tmp_path))
        r = store.create_runner("windows", "fake", _runner(port, priv, pub)["config"], {"private_key": priv}, pub)
        manager = TestManager(store)
        run = manager.start(_job(tmp_path), r["id"])
        while manager._tasks:
            await asyncio.sleep(0.05)
        fake.server.close()
        return run
    return asyncio.run(scenario())


def test_progress_on_stderr_does_not_fail_the_test(tmp_path: Path, monkeypatch):
    run = _run_on(tmp_path, monkeypatch, noisy=True)
    assert run.status == "passed", (run.error, run.events)


def test_run_folder_error_is_readable(tmp_path: Path, monkeypatch):
    run = _run_on(tmp_path, monkeypatch, deny=True)
    message = " ".join([str(run.error)] + [e["msg"] for e in run.events])
    assert "Access to the path 'C:\\ProgramData\\IntunePackagerRunner' is denied." in message, message
    assert "CLIXML" not in message and "<Objs" not in message


def test_testability_and_spec(tmp_path: Path):
    job = _job(tmp_path)
    assert check_testable(job) is None
    job.ui["result"]["install_behavior"] = "user"
    assert check_testable(job) is None  # user-context installs run as the logged-on user
    spec = build_spec({"install_command": "x", "detection_rules": [{"type": "msi"}]})
    assert spec["max_install_minutes"] == 60 and spec["return_codes"][2] == {"code": 3010, "type": "softReboot"}
    assert spec["install_behavior"] == "system" and spec["device_restart_behavior"] == "basedOnReturnCode"
    spec = build_spec({"install_behavior": "user", "device_restart_behavior": "force"})
    assert spec["install_behavior"] == "user" and spec["device_restart_behavior"] == "force"


def test_report_with_user_context_and_restart():
    from app.testing import TestRun
    det = lambda d: {"detected": d, "rules": [{"index": 1, "detail": "x"}]}  # noqa: E731
    run = TestRun(id="x", job_id="j", runner_id="r", runner_name="kvm01", runner_type="vmhost", number=1, status="passed",
                  result={"passed": True, "context": "user", "user": {"name": "PC\\user", "admin": False},
                          "install": {"command": "setup.exe", "exit_code": 3010, "interpreted": "softReboot", "duration_s": 5},
                          "detection_before": det(False), "detection_after_install": det(False),
                          "detection_after_install_restart": det(True), "restarts": ["after the install (exit code 3010 = softReboot)"],
                          "screenshots": ["screenshot-01.png"]})
    md = render_report(run)
    assert "ran as PC\\user" in md and "Detection after the restart | ✅ detected" in md
    assert "## Restarts" in md and "Windows restarted after the install (exit code 3010" in md
    assert "dialogs are visible" in md and "without elevation" in md
    run.result["install"] = {"command": "setup.exe", "exit_code": None, "interpreted": "restarted", "restarted_by_installer": True}
    assert "restarted Windows before returning" in render_report(run)


def test_report_for_failed_and_error_runs():
    from app.testing import TestRun
    run = TestRun(id="x", job_id="j", runner_id="r", runner_name="pc", runner_type="windows", number=2, status="failed",
                  result={"passed": False, "issues": ["The install did not finish within 60 minutes."],
                          "install": {"command": "setup.exe /S", "exit_code": None, "timed_out": True, "interpreted": "timeout",
                                      "duration_s": 3600, "waiting_processes": [{"name": "setup.exe", "pid": 4, "command_line": "setup.exe /S"}]}})
    md = render_report(run)
    assert "Problems found" in md and "❌ timeout" in md and "`setup.exe` (PID 4)" in md
    err = TestRun(id="y", job_id="j", runner_id="r", runner_name="pc", runner_type="windows", number=3, status="error", error="Cannot reach")
    assert "Test could not run:** Cannot reach" in render_report(err)


def test_registry_has_builtin():
    assert runners.get("windows").label == "Windows machine"
    with pytest.raises(RunnerError):
        raise RunnerError("x")
