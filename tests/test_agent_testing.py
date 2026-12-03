"""Phase 3: the packaging agent tests its own package (test_package) and the result shows what was verified."""
from __future__ import annotations

import asyncio
import json
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from app import agent as agent_mod
from app import jobs
from app.agent import PackagingAgent, Workspace
from app.llm import ChatSession, StepResult, ToolCall
from app.runners import ssh
from app.store import Store, load_fernet
from app.testing import TestManager, agent_summary, log_excerpts, TestRun
from tests.test_vmhost import ForcedCommandHost, host  # noqa: F401 - fixture

DRAFT = {"setup_file": "install.ps1", "install_command": "powershell.exe -ExecutionPolicy Bypass -File .\\install.ps1",
         "uninstall_command": "powershell.exe -ExecutionPolicy Bypass -File .\\uninstall.ps1",
         "detection_rules": [{"type": "file", "path": "%ProgramFiles%\\Acme", "file_or_folder": "acme.exe", "file_method": "exists"}],
         "main_executable": "%ProgramFiles%\\Acme\\acme.exe"}
FINISH = {"feasible": True, "language": "en", "summary": "Acme via wrapper.", "app": {"name": "Acme", "version": "1.0"}, **DRAFT}


class ScriptedSession(ChatSession):
    """Plays back tool calls; records what the agent answered."""

    def __init__(self, script: list[list[tuple[str, dict]]]):
        super().__init__("sys", [])
        self.script = list(script)
        self.results: list[tuple[str, str, bool]] = []

    async def step(self) -> StepResult:
        calls = self.script.pop(0)
        return StepResult("", [ToolCall(id=f"c{len(self.results)}-{i}", name=n, arguments=a) for i, (n, a) in enumerate(calls)])

    def add_tool_results(self, results, note=None):
        self.results += [(c.name, out, err) for c, out, err in results]

    def add_user_message(self, text):
        self.messages = getattr(self, "messages", []) + [text]


def use_script(monkeypatch, script) -> dict:
    holder = {}

    def factory(system, tools):
        s = ScriptedSession(script)
        s.system, s.tools = system, tools
        holder["session"] = s
        return s

    monkeypatch.setattr(agent_mod, "create_session", factory)
    return holder


class FakeTester:
    def __init__(self, outcomes: list[str], max_runs: int = 3):
        self.label = "kvm01"
        self.images = [{"name": "win11-bare", "description": "nothing extra"}, {"name": "win11-runtimes", "description": "VC++, .NET"}]
        self.default_image = "win11-bare"
        self.max_runs = max_runs
        self.outcomes = list(outcomes)
        self.calls: list[tuple[dict, str | None]] = []

    async def run(self, draft, image, progress):
        self.calls.append((draft, image))
        progress("Installing as SYSTEM")
        status = self.outcomes.pop(0)
        return f"Test {len(self.calls)} on kvm01, image {image}: {status.upper()}", status


def _workspace(tmp_path: Path) -> Workspace:
    ws = Workspace(tmp_path / "job")
    (ws.source / "install.ps1").write_text("Write-Output install")
    (ws.source / "uninstall.ps1").write_text("Write-Output uninstall")
    return ws


def test_agent_must_test_and_can_compare_images(tmp_path: Path, monkeypatch):
    ws = _workspace(tmp_path)
    finish = dict(FINISH, dependencies=[{"name": "Microsoft Visual C++ 2015-2022 Redistributable (x64)", "impact": "app_fails",
                                         "reason": "test 1 on win11-bare: DLL not found; test 2 on win11-runtimes passed",
                                         "provided_by": "intune_dependency"}])
    holder = use_script(monkeypatch, [
        [("finish", finish)],                                     # rejected: not tested
        [("test_package", dict(DRAFT))],                          # default image win11-bare -> failed
        [("test_package", dict(DRAFT, image="win11-runtimes"))],  # passed
        [("test_package", dict(DRAFT, image="win10"))],           # unknown image
        [("finish", finish)],
    ])
    tester = FakeTester(["failed", "passed"])
    events = []
    agent = PackagingAgent(ws, lambda k, m: events.append((k, m)), max_steps=20, tester=tester)
    result = asyncio.run(agent.loop("go"))
    s = holder["session"]
    assert "## Testing on a real Windows" in s.system and "`win11-runtimes` (VC++, .NET)" in s.system
    tool = next(t for t in s.tools if t["name"] == "test_package")
    assert tool["parameters"]["properties"]["image"]["enum"] == ["win11-bare", "win11-runtimes"]
    assert [t["name"] for t in s.tools][-2:] == ["test_package", "finish"]
    names = [(n, err) for n, _o, err in s.results]
    assert names[0] == ("finish", True) and "not tested the package yet" in s.results[0][1]
    assert [img for _d, img in tester.calls] == ["win11-bare", "win11-runtimes"]
    assert tester.calls[0][0]["install_behavior"] == "system"
    assert "FAILED" in s.results[1][1] and "(2 test run(s) left" in s.results[1][1]
    assert s.results[3][2] and "unknown image" in s.results[3][1]
    assert result["dependencies"][0]["impact"] == "app_fails"
    assert ("tool", "Installing as SYSTEM") in events
    assert any(m.startswith("Testing the package on kvm01 (win11-bare), test 1 of max. 3") for _k, m in events)


def test_test_budget_and_validation(tmp_path: Path, monkeypatch):
    ws = _workspace(tmp_path)
    holder = use_script(monkeypatch, [
        [("test_package", dict(DRAFT, install_command=""))],  # not ready
        [("test_package", dict(DRAFT))],
        [("test_package", dict(DRAFT))],                      # budget used
        [("finish", FINISH)],
    ])
    agent = PackagingAgent(ws, lambda k, m: None, max_steps=20, tester=FakeTester(["failed"], max_runs=1))
    asyncio.run(agent.loop("go"))
    r = holder["session"].results
    assert r[0][2] and "not ready to test" in r[0][1] and "install_command is missing" in r[0][1]
    assert r[2][2] and "all 1 test runs" in r[2][1]
    assert r[3] == ("finish", "Accepted.", False)  # a failed test still allows finish (the outcome goes into warnings)


def test_user_context_package_is_tested_as_user(tmp_path: Path, monkeypatch):
    ws = _workspace(tmp_path)
    user_draft = dict(DRAFT, install_behavior="user", device_restart_behavior="suppress")
    holder = use_script(monkeypatch, [
        [("finish", dict(FINISH, **user_draft))],  # user-context packages must be tested too
        [("test_package", user_draft)],
        [("finish", dict(FINISH, **user_draft))],
    ])
    tester = FakeTester(["passed"])
    asyncio.run(PackagingAgent(ws, lambda k, m: None, max_steps=10, tester=tester).loop("go"))
    s = holder["session"]
    assert s.results[0][2] and "not tested the package yet" in s.results[0][1]
    assert tester.calls[0][0]["install_behavior"] == "user"
    assert tester.calls[0][0]["device_restart_behavior"] == "suppress"
    props = next(x for x in s.tools if x["name"] == "test_package")["parameters"]["properties"]
    assert "install_behavior" in props and "device_restart_behavior" in props
    assert "standard user" in s.system and s.results[-1] == ("finish", "Accepted.", False)


def test_without_tester_nothing_changes(tmp_path: Path, monkeypatch):
    ws = _workspace(tmp_path)
    holder = use_script(monkeypatch, [[("test_package", DRAFT)], [("finish", FINISH)]])
    asyncio.run(PackagingAgent(ws, lambda k, m: None, max_steps=10).loop("go"))
    s = holder["session"]
    assert "test_package" not in [t["name"] for t in s.tools] and "Testing on a real Windows" not in s.system
    assert s.results[0][2] and "unknown tool" in s.results[0][1]


def test_log_excerpts_and_summary(tmp_path: Path):
    logs = tmp_path / "logs.zip"
    msi = "\n".join([f"line {i}" for i in range(200)] + ["MSI (s) Note: 1: 1708", "Action ended: INSTALL. Return value 3."]
                    + [f"tail {i}" for i in range(5)])
    with zipfile.ZipFile(logs, "w") as zf:
        zf.writestr("Temp/acme-install.log", "﻿" + msi)
        zf.writestr("Temp/MSI1a2b.LOG", ("Error 1603: fatal error during installation.\r\n").encode("utf-16"))
        zf.writestr("screenshots/screenshot-01.png", b"png")
    text = log_excerpts(logs)
    assert "Return value 3" in text and "Error 1603" in text and "tail 4" in text and "line 50" not in text
    run = TestRun(id="x", job_id="j", runner_id="r", runner_name="kvm01", runner_type="vmhost", number=2, status="failed",
                  image="win11-bare", result={"passed": False, "issues": ["The install ended with exit code 1603 (failed)."],
                                              "logs": ["a"], "detection_before": {"detected": False, "rules": [1, 2]}})
    summary = agent_summary(run, logs)
    assert summary.startswith("Test 2 on kvm01, image win11-bare: FAILED") and "1603" in summary
    assert '"logs"' not in summary and '"rules"' not in summary and "Log excerpts" in summary


# --------------------------------------------------------------------------- end to end
def test_job_with_auto_test_on_vm_host(host, tmp_path: Path, monkeypatch):  # noqa: F811
    """JobManager -> agent -> test_package -> TestManager -> vmhost plugin -> SSH -> ip-vmhost -> fake QEMU."""
    monkeypatch.setattr(jobs, "settings", replace(jobs.settings, data_dir=tmp_path / "pkg", agent_max_tests=2))
    monkeypatch.setattr("app.runners.vmhost.POLL_SECONDS", 0.05)
    script = [
        [("write_file", {"path": "source/install.ps1", "content": "Write-Output install"}),
         ("write_file", {"path": "source/uninstall.ps1", "content": "Write-Output uninstall"})],
        [("test_package", dict(DRAFT))],
        [("finish", dict(FINISH, notes=["Test 1 passed on win11-bare."]))],
    ]
    use_script(monkeypatch, script)

    async def go():
        priv, pub = ssh.generate_keypair("t")
        fake = ForcedCommandHost(host["env"])
        port = await fake.start(pub)
        store = Store(tmp_path / "db.sqlite", load_fernet("k", tmp_path))
        r = store.create_runner("vmhost", "kvm01", {"host": "127.0.0.1", "port": port, "username": "ipr-vmhost",
                                                    "image": "win11-bare", "parallel": 1}, {"private_key": priv}, pub)
        store.update_runner(r["id"], status={"online": True, "capabilities": {"images": [
            {"name": "win11-bare", "description": "nothing extra"}]}})
        manager = jobs.JobManager()
        manager.tests = TestManager(store)
        job = manager.new_job("Acme", test_runner_id=r["id"], test_image="win11-bare")
        await manager._run(job)
        fake.server.close()
        return job

    job = asyncio.run(go())
    assert job.status == "done", (job.error, job.events)
    msgs = [e["msg"] for e in job.events]
    assert any(m.startswith("Testing the package on kvm01 (win11-bare)") for m in msgs)
    assert any(m.startswith("Windows is up") for m in msgs) and "Test 1: passed" in msgs
    v = job.ui["verification"]
    assert v["status"] == "passed" and v["image"] == "win11-bare" and v["test"] == 1
    assert "## Test on Windows" in job.ui["readme"] and "**Passed.**" in job.ui["readme"]
    [t] = job.tests
    assert t.origin == "agent" and t.status == "passed" and t.report
    spec = json.loads((job.dir / "tests" / f"01-{t.id}" / "spec.json").read_text())
    assert spec["smoke_test"] == {"path": "%ProgramFiles%\\Acme\\acme.exe", "seconds": 15}
    names = zipfile.ZipFile(job.zip_path).namelist()
    assert {"Acme/tests/01-kvm01/report.md", "Acme/tests/01-kvm01/result.json"} <= set(names)
    meta = json.loads(zipfile.ZipFile(job.zip_path).read("Acme/intune-app.json"))
    assert meta["verification"]["status"] == "passed"


def test_verification_detects_changes_after_test(tmp_path: Path, monkeypatch):
    """When the AI changes the package after its last test, the result says it is not tested."""
    from types import SimpleNamespace
    from app.testing import build_spec, fingerprint, verification
    src = tmp_path / "job" / "source"
    src.mkdir(parents=True)
    (src / "install.ps1").write_text("a")
    job = SimpleNamespace(dir=tmp_path / "job", tests=[])
    fp = fingerprint(src, build_spec(FINISH))
    job.tests.append(TestRun(id="1", job_id="j", runner_id="r", runner_name="kvm01", runner_type="vmhost", number=1,
                             status="passed", origin="agent", fingerprint=fp, image="win11-bare", result={"issues": []}))
    assert verification(job, dict(FINISH))["status"] == "passed"
    assert verification(job, dict(FINISH, app={"name": "Renamed"}, notes=["x"]))["status"] == "passed"  # cosmetic
    assert verification(job, dict(FINISH, install_command="other"))["status"] == "changed"
    (src / "install.ps1").write_text("changed content")
    v = verification(job, dict(FINISH))
    assert v["status"] == "changed" and v["test_status"] == "passed"
    job.tests[0].origin = "user"
    assert verification(job, dict(FINISH)) is None
