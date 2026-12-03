"""Test runs: send a finished package to a runner, collect the result, add the report to the job's zip."""
from __future__ import annotations

import asyncio
import hashlib
import inspect
import io
import json
import logging
import re
import threading
import time
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import runners
from .config import settings
from .intunewin import _zip_source
from .runners import Live, RunnerContext, RunnerError
from .store import Store

log = logging.getLogger(__name__)
_zip_locks: dict[str, threading.Lock] = {}

DEFAULT_CODES = [{"code": 0, "type": "success"}, {"code": 1707, "type": "success"}, {"code": 3010, "type": "softReboot"},
                 {"code": 1641, "type": "hardReboot"}, {"code": 1618, "type": "retry"}]


@dataclass
class TestRun:
    __test__ = False  # not a pytest test class
    id: str
    job_id: str
    runner_id: str
    runner_name: str
    runner_type: str
    number: int
    status: str = "queued"  # queued | running | passed | failed | error
    created: float = field(default_factory=time.time)
    finished: float | None = None
    events: list[dict] = field(default_factory=list)
    result: dict | None = None
    error: str | None = None
    report: str | None = None
    has_logs: bool = False
    image: str | None = None  # VM image, for runners that have several
    origin: str = "user"  # user | agent (the AI tested while packaging)
    fingerprint: str | None = None  # package content + commands + detection that were tested
    listener: Callable[[str], None] | None = field(default=None, repr=False, compare=False)
    # live view: the latest screenshot of the test machine, taken only while someone watches (watched_until)
    screen: bytes | None = field(default=None, repr=False, compare=False)
    screen_time: float | None = None
    watched_until: float = 0.0

    def emit(self, msg: str) -> None:
        self.events.append({"t": round(time.time() - self.created, 1), "msg": msg})
        if self.listener:
            try:
                self.listener(msg)
            except Exception:  # progress display must never break a test
                log.exception("test listener failed")

    def public(self) -> dict:
        return {
            "id": self.id, "number": self.number, "runner_id": self.runner_id, "runner_name": self.runner_name,
            "runner_type": self.runner_type, "image": self.image, "origin": self.origin, "status": self.status, "events": self.events, "error": self.error,
            "result": self.result, "report": self.report, "has_logs": self.has_logs,
            "elapsed": round((self.finished or time.time()) - self.created),
            "screen_time": self.screen_time if self.status in ("queued", "running") else None,
        }


def build_spec(result: dict) -> dict:
    """The part of the agent's result the harness needs."""
    spec = {
        "app": (result.get("app") or {}).get("name"),
        "version": (result.get("app") or {}).get("version"),
        "setup_file": result.get("setup_file"),
        "install_command": result.get("install_command"),
        "uninstall_command": result.get("uninstall_command"),
        "install_behavior": result.get("install_behavior") or "system",
        "device_restart_behavior": result.get("device_restart_behavior") or "basedOnReturnCode",
        "max_install_minutes": int(result.get("max_install_minutes") or 60),
        "return_codes": result.get("return_codes") or DEFAULT_CODES,
        "detection_rules": result.get("detection_rules") or [],
    }
    if result.get("main_executable"):
        spec["smoke_test"] = {"path": result["main_executable"], "seconds": int(result.get("smoke_test_seconds") or 15)}
    return spec


FINGERPRINT_KEYS = ("setup_file", "install_command", "uninstall_command", "install_behavior", "device_restart_behavior",
                    "max_install_minutes", "return_codes", "detection_rules")


def fingerprint(source: Path, spec: dict) -> str:
    """Identifies what was tested: the package files (name, size, mtime) and everything Intune uses to install
    and detect it. Cosmetic fields (name, version, notes) do not count."""
    h = hashlib.sha256(json.dumps({k: spec.get(k) for k in FINGERPRINT_KEYS}, sort_keys=True).encode())
    for p in sorted(source.rglob("*")):
        if p.is_file():
            st = p.stat()
            h.update(f"{p.relative_to(source).as_posix()}\0{st.st_size}\0{st.st_mtime_ns}\n".encode())
    return h.hexdigest()[:24]


LOG_HINT = re.compile(r"error|fail|exception|denied|not found|return value 3|exit code|1603|rollback|cannot|unable", re.I)


def _decode(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or (len(data) > 3 and data[1:2] == b"\0" and data[3:4] == b"\0"):
        return data.decode("utf-16", "replace")
    return data.decode("utf-8-sig", "replace")


def log_excerpts(logs_zip: Path, budget: int = 6000) -> str:
    """The interesting lines of the collected logs, for the AI (errors with context, plus each log's end)."""
    if not logs_zip.is_file():
        return ""
    try:
        zf = zipfile.ZipFile(logs_zip)
    except zipfile.BadZipFile:
        return ""
    with zf:
        names = [n for n in zf.namelist() if n.lower().endswith((".log", ".txt")) and not n.startswith("screenshots/")]
        names.sort(key=lambda n: (not re.search(r"install|setup|msi", n, re.I), -zf.getinfo(n).file_size))
        parts: list[str] = []
        per_file = max(800, budget // max(1, min(len(names), 4)))
        for name in names[:4]:
            lines = _decode(zf.read(name)[:4 << 20]).splitlines()
            keep: list[int] = []
            for i, line in enumerate(lines):
                if LOG_HINT.search(line):
                    keep += [i - 1, i, i + 1]
            keep += list(range(max(0, len(lines) - 12), len(lines)))
            picked, last = [], -2
            for i in sorted(set(k for k in keep if 0 <= k < len(lines))):
                if i != last + 1:
                    picked.append("...")
                picked.append(lines[i][:300])
                last = i
            text = "\n".join(picked)
            parts.append(f"== {name} ({len(lines)} lines) ==\n" + (text[-per_file:] if len(text) > per_file else text))
        return "\n".join(parts)[:budget]


def agent_summary(run: TestRun, logs_zip: Path | None = None) -> str:
    """What the AI gets back from test_package."""
    head = f"Test {run.number} on {run.runner_name}" + (f", image {run.image}" if run.image else "")
    if run.status == "error":
        return f"{head}: the test could not run: {run.error}"
    r = dict(run.result or {})
    for key in ("logs", "started", "finished", "harness_version", "screenshots"):
        r.pop(key, None)
    for key in ("detection_before", "detection_after_uninstall", "detection_after_uninstall_restart"):
        if isinstance(r.get(key), dict) and not r[key].get("detected"):
            r[key] = {"detected": False}
    verdict = "PASSED" if run.status == "passed" else "FAILED"
    text = f"{head}: {verdict}\n{json.dumps(r, ensure_ascii=False, indent=1)[:9000]}"
    excerpts = log_excerpts(logs_zip) if logs_zip else ""
    if excerpts:
        text += "\n\nLog excerpts (errors with context and the end of each log):\n" + excerpts
    return text


def check_testable(job) -> str | None:
    """Why a job cannot be tested, or None."""
    if job.mode != "app":
        return "Only Win32 app packages can be tested."
    if job.status != "done" or not job.ui:
        return "The package is not finished yet."
    if not job.ui.get("feasible"):
        return "There is no package to test."
    r = job.ui.get("result") or {}
    if not r.get("install_command") or not r.get("detection_rules"):
        return "The result has no install command or no detection rules."
    source = job.dir / "source"
    if not source.is_dir() or not any(p.is_file() for p in source.rglob("*")):
        return "The package content is no longer available (jobs expire)."
    return None


def _slug(text: str) -> str:
    return re.sub(r"[^\w.-]+", "-", text).strip("-.")[:40] or "runner"


def _mark(ok) -> str:
    return "✅" if ok else "❌"


def render_report(run: TestRun) -> str:
    r = run.result or {}
    image = (run.result or {}).get("vm_image") or run.image
    lines = [f"# Test {run.number}: {run.runner_name}" + (f" ({image})" if image else ""), ""]
    if run.status == "error":
        return "\n".join(lines + [f"**Test could not run:** {run.error}", ""])
    verdict = "Passed" if r.get("passed") else "Problems found"
    user = r.get("context") == "user"
    who = f"as {(r.get('user') or {}).get('name') or 'the logged-on user'}" if user else "as SYSTEM"
    lines += [f"**{verdict}** · {r.get('os', '')} · {r.get('computer', '')} · ran {who}", ""]
    if r.get("error"):
        lines += [f"**Harness error:** {r['error']}", ""]
    if r.get("issues"):
        lines += ["## Problems", ""] + [f"- {i}" for i in r["issues"]] + [""]
    if r.get("notes"):
        lines += ["## Notes", ""] + [f"- {n}" for n in r["notes"]] + [""]

    def cmd_rows(label: str, c: dict | None) -> list[str]:
        if not c:
            return [f"| {label} | not run | | |"]
        if c.get("restarted_by_installer"):
            return [f"| {label} | ⚠️ restarted Windows before returning an exit code | | "
                    f"`{str(c.get('command', '')).replace('|', '\\|')}` |"]
        code = "timeout" if c.get("timed_out") else c.get("exit_code")
        return [f"| {label} | {_mark(c.get('interpreted') in ('success', 'softReboot', 'hardReboot'))} {code} "
                f"({c.get('interpreted')}) | {c.get('duration_s')} s | `{str(c.get('command', '')).replace('|', '\\|')}` |"]

    def det_row(label: str, d: dict | None, expected: bool) -> str:
        if not d:
            return f"| {label} | not checked | | |"
        detail = "; ".join(f"{x.get('index')}: {x.get('detail')}" for x in d.get("rules") or []).replace("|", "\\|")
        return f"| {label} | {_mark(bool(d.get('detected')) == expected)} {'detected' if d.get('detected') else 'not detected'} | | {detail} |"

    rows = [det_row("Detection before install", r.get("detection_before"), False), *cmd_rows("Install", r.get("install"))]
    if r.get("detection_after_install") or not r.get("detection_after_install_restart"):
        rows.append(det_row("Detection after install", r.get("detection_after_install"), True))
    if r.get("detection_after_install_restart"):
        rows.append(det_row("Detection after the restart", r.get("detection_after_install_restart"), True))
    rows += cmd_rows("Uninstall", r.get("uninstall"))
    if r.get("detection_after_uninstall") or not r.get("detection_after_uninstall_restart"):
        rows.append(det_row("Detection after uninstall", r.get("detection_after_uninstall"), False))
    if r.get("detection_after_uninstall_restart"):
        rows.append(det_row("Detection after the restart", r.get("detection_after_uninstall_restart"), False))
    lines += ["## Steps", "", "| Step | Result | Time | Details |", "|---|---|---|---|", *rows, ""]
    if r.get("restarts"):
        lines += ["## Restarts", ""] + [f"- Windows restarted {x}" for x in r["restarts"]] + [""]
    for key, label in (("install", "Install"), ("uninstall", "Uninstall")):
        c = r.get(key) or {}
        if c.get("waiting_processes"):
            lines += [f"**{label} was still running these processes when it timed out:**", ""]
            lines += [f"- `{p.get('name')}` (PID {p.get('pid')}): `{p.get('command_line')}`" for p in c["waiting_processes"]] + [""]
    added = (r.get("changes_after_install") or {}).get("arp_added") or []
    if added:
        lines += ["## Added to Programs and Features", ""]
        lines += [f"- {a.get('name')} {a.get('version') or ''} ({a.get('publisher') or 'unknown publisher'})" for a in added] + [""]
    services = (r.get("changes_after_install") or {}).get("services_added") or []
    if services:
        lines += ["## New services", ""] + [f"- `{s}`" for s in services] + [""]
    if r.get("logs"):
        lines += ["## Logs", "", "In `logs.zip`: " + ", ".join(f"`{n}`" for n in r["logs"]), ""]
    if r.get("screenshots"):
        lines += [f"Screenshots of the VM screen are in `logs.zip` under `screenshots/`: {', '.join(r['screenshots'])}. " + (
            "The install ran in the user's session, so its windows and dialogs are visible there." if user else
            "Installers running as SYSTEM show their windows on a hidden desktop, so dialogs of a hanging install are "
            "usually not visible there."), ""]
    how = ("the logged-on user without elevation, in the user's session, detection checked as that user" if user
           else "SYSTEM account, session 0")
    lines += [f"> Tested by emulating the Intune Management Extension: {how}, commands started from 32-bit cmd.exe in the "
              "package folder, Windows restarted when the return code or the restart behavior asks for it. A real Intune "
              "deployment can still differ (policies, Autopilot/ESP, domain, other apps).", ""]
    return "\n".join(lines)


class TestManager:
    __test__ = False

    def __init__(self, store: Store):
        self.store = store
        self._sems: dict[str, asyncio.Semaphore] = {}
        self._tasks: set[asyncio.Task] = set()

    def _sem(self, runner_id: str, slots: int) -> asyncio.Semaphore:
        if runner_id not in self._sems:
            self._sems[runner_id] = asyncio.Semaphore(max(1, slots))
        return self._sems[runner_id]

    def runner_choice(self, runner_id: str) -> tuple[dict, object] | None:
        runner = self.store.get_runner(runner_id) if runner_id else None
        plugin = runners.get(runner["type"]) if runner else None
        return (runner, plugin) if plugin else None

    def start(self, job, runner_id: str, image: str | None = None) -> TestRun:
        problem = check_testable(job)
        if problem:
            raise ValueError(problem)
        runner = self.store.get_runner(runner_id)
        if not runner:
            raise ValueError("Runner not found")
        if not runners.get(runner["type"]):
            raise ValueError(f"Runner type '{runner['type']}' is not available on this server")
        if image and not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,39}", image):
            raise ValueError("Invalid image name")
        run = TestRun(id=uuid.uuid4().hex[:16], job_id=job.id, runner_id=runner["id"], runner_name=runner["name"],
                      runner_type=runner["type"], number=len(job.tests) + 1, image=image or None)
        run.emit(f"Queued on {runner['name']}" + (f" ({image})" if image else ""))
        job.tests.append(run)
        task = asyncio.create_task(self._run(job, run))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return run

    async def run_for_agent(self, job, runner_id: str, image: str | None, spec: dict,
                            listener: Callable[[str], None] | None = None) -> TestRun:
        """A test the AI starts while packaging: the current source/ with the AI's draft. Waits for the end."""
        runner = self.store.get_runner(runner_id)
        if not runner or not runners.get(runner["type"]):
            raise ValueError("The test runner of this job is no longer available")
        run = TestRun(id=uuid.uuid4().hex[:16], job_id=job.id, runner_id=runner["id"], runner_name=runner["name"],
                      runner_type=runner["type"], number=len(job.tests) + 1, image=image or None, origin="agent",
                      fingerprint=fingerprint(job.dir / "source", spec), listener=listener)
        run.emit(f"Started by the AI on {runner['name']}" + (f" ({image})" if image else ""))
        job.tests.append(run)
        await self._run(job, run, dict(spec))
        return run

    def add_finished_to_zip(self, job) -> None:
        """Tests that ran before the zip existed (the AI's tests) are added once it is built."""
        for run in job.tests:
            if run.finished:
                try:
                    self._add_to_zip(job, run, self.run_dir(job, run))
                except Exception:
                    log.exception("could not add test %s to the zip", run.id)

    @staticmethod
    def run_dir(job, run: TestRun) -> Path:
        return job.dir / "tests" / f"{run.number:02d}-{run.id}"

    async def _run(self, job, run: TestRun, spec: dict | None = None) -> None:
        runner = self.store.get_runner(run.runner_id, with_secrets=True)
        plugin = runners.get(run.runner_type) if runner else None
        if not runner or not plugin:
            run.status, run.error = "error", "Runner was removed"
            run.finished = time.time()
            return
        sem = self._sem(run.runner_id, plugin.slots(runner["config"]))
        if sem.locked():
            run.emit("Waiting for the runner to be free")
        out_dir = job.dir / "tests" / f"{run.number:02d}-{run.id}"
        out_dir.mkdir(parents=True, exist_ok=True)
        async with sem:
            run.status = "running"
            package = out_dir / "package.zip"
            try:
                run.emit("Preparing the package content")
                await asyncio.to_thread(_zip_source, job.dir / "source", package)
                ctx = RunnerContext(runner, lambda keys: self.store.update_runner(run.runner_id, host_keys=keys))
                spec = spec or build_spec(job.ui["result"])
                if run.image:
                    spec["image"] = run.image
                extra = {"live": Live(run)} if "live" in inspect.signature(plugin.run_test).parameters else {}
                result = await asyncio.wait_for(
                    plugin.run_test(ctx, run.id, spec, package, out_dir, run.emit, **extra), settings.test_max_minutes * 60)
                run.result = result
                run.status = "passed" if result.get("passed") else "failed"
                run.has_logs = (out_dir / "logs.zip").is_file()
                run.emit("Test passed" if run.status == "passed" else "Test finished with problems")
            except asyncio.TimeoutError:
                run.status, run.error = "error", f"The test took longer than {settings.test_max_minutes} minutes"
                run.emit(run.error)
            except RunnerError as exc:
                run.status, run.error = "error", str(exc)
                run.emit(f"Error: {exc}")
            except Exception as exc:
                log.exception("test %s failed", run.id)
                run.status, run.error = "error", f"Internal error: {type(exc).__name__}: {exc}"
                run.emit(run.error)
            finally:
                package.unlink(missing_ok=True)
                run.finished = time.time()
                run.screen = None
        run.report = render_report(run)
        (out_dir / "report.md").write_text(run.report, encoding="utf-8")
        if run.result is not None:
            (out_dir / "result.json").write_text(json.dumps(run.result, indent=2, ensure_ascii=False), encoding="utf-8")
        try:
            await asyncio.to_thread(self._add_to_zip, job, run, out_dir)
        except Exception:
            log.exception("could not add test %s to the zip", run.id)

    @staticmethod
    def _add_to_zip(job, run: TestRun, out_dir: Path) -> None:
        if not job.zip_path or not job.zip_path.is_file():
            return
        folder = (job.ui or {}).get("folder") or "app"
        prefix = f"{folder}/tests/{run.number:02d}-{_slug(run.runner_name)}"
        lock = _zip_locks.setdefault(job.id, threading.Lock())
        with lock, zipfile.ZipFile(job.zip_path, "a", zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            for name in ("report.md", "result.json", "logs.zip"):
                p = out_dir / name
                if p.is_file():
                    zf.write(p, f"{prefix}/{name}", compress_type=zipfile.ZIP_STORED if name.endswith(".zip") else zipfile.ZIP_DEFLATED)

    def logs_path(self, job, run: TestRun) -> Path:
        return self.run_dir(job, run) / "logs.zip"


def verification(job, result: dict) -> dict | None:
    """How the final package relates to the AI's tests: tested as delivered (passed/failed) or changed afterwards."""
    runs = [t for t in job.tests if t.origin == "agent"]
    if not runs:
        return None
    done = [t for t in runs if t.status in ("passed", "failed")]
    if not done:
        return {"status": "error", "message": runs[-1].error or "The test could not run"}
    fp = fingerprint(job.dir / "source", build_spec(result))
    matching = [t for t in done if t.fingerprint == fp]
    if not matching:
        last = done[-1]
        return {"status": "changed", "test": last.number, "test_status": last.status,
                "runs": [_run_ref(t) for t in done]}
    final = matching[-1]
    return {"status": final.status, "test": final.number, "runner": final.runner_name, "image": final.image,
            "issues": list((final.result or {}).get("issues") or [])[:5], "runs": [_run_ref(t) for t in matching]}


def _run_ref(t: TestRun) -> dict:
    return {"number": t.number, "status": t.status, "runner": t.runner_name, "image": t.image}


PROGRESS_PREFIXES = ("Creating a fresh VM", "Windows is up", "Running the install", "The install finished", "Starting the app",
                     "App start", "Running the uninstall", "The uninstall finished", "Restarting Windows", "Windows has restarted",
                     "Windows does not answer", "Windows answers again", "Connection lost", "Connected again",
                     "Looking for the logged-on user", "Error", "VM host busy", "Waiting for the runner",
                     "Installing", "Install finished", "Uninstalling", "Uninstall finished")  # (last four: harness v2)


class AgentTester:
    """Lets the packaging agent test its draft on the runner the user chose for the job."""

    def __init__(self, manager: TestManager, job, runner: dict, image: str | None, max_runs: int):
        self.manager = manager
        self.job = job
        self.runner_id = runner["id"]
        self.label = runner["name"]
        caps = (runner.get("status") or {}).get("capabilities") or {}
        self.images = [{"name": i.get("name"), "description": i.get("description") or ""}
                       for i in caps.get("images") or [] if isinstance(i, dict) and i.get("name")]
        names = [i["name"] for i in self.images]
        configured = (runner.get("config") or {}).get("image")
        self.default_image = image if image in names else configured if configured in names else (names[0] if names else None)
        self.max_runs = max(0, max_runs)

    @classmethod
    def for_job(cls, manager: TestManager | None, job, max_runs: int) -> "AgentTester | None":
        if manager is None or not getattr(job, "test_runner_id", None):
            return None
        choice = manager.runner_choice(job.test_runner_id)
        if not choice:
            job.emit("step", "The test runner chosen for this job is no longer available, packaging without tests")
            return None
        return cls(manager, job, choice[0], getattr(job, "test_image", None), max_runs)

    async def run(self, draft: dict, image: str | None, progress) -> tuple[str, str]:
        spec = build_spec(draft)
        if image:
            spec["image"] = image
        def relay(msg: str) -> None:
            if msg.startswith(PROGRESS_PREFIXES):
                progress(msg[:200])

        try:
            run = await self.manager.run_for_agent(self.job, self.runner_id, image, spec, relay)
        except ValueError as exc:
            return f"The test could not run: {exc}", "error"
        run.listener = None
        return agent_summary(run, self.manager.logs_path(self.job, run)), run.status

    def verification(self, result: dict) -> dict | None:
        return verification(self.job, result)
