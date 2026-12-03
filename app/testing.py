"""Test runs: send a finished package to a runner, collect the result, add the report to the job's zip."""
from __future__ import annotations

import asyncio
import json
import logging
import re
import threading
import time
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from . import runners
from .config import settings
from .intunewin import _zip_source
from .runners import RunnerContext, RunnerError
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

    def emit(self, msg: str) -> None:
        self.events.append({"t": round(time.time() - self.created, 1), "msg": msg})

    def public(self) -> dict:
        return {
            "id": self.id, "number": self.number, "runner_id": self.runner_id, "runner_name": self.runner_name,
            "runner_type": self.runner_type, "image": self.image, "status": self.status, "events": self.events, "error": self.error,
            "result": self.result, "report": self.report, "has_logs": self.has_logs,
            "elapsed": round((self.finished or time.time()) - self.created),
        }


def build_spec(result: dict) -> dict:
    """The part of the agent's result the harness needs."""
    return {
        "app": (result.get("app") or {}).get("name"),
        "version": (result.get("app") or {}).get("version"),
        "setup_file": result.get("setup_file"),
        "install_command": result.get("install_command"),
        "uninstall_command": result.get("uninstall_command"),
        "install_behavior": result.get("install_behavior") or "system",
        "max_install_minutes": int(result.get("max_install_minutes") or 60),
        "return_codes": result.get("return_codes") or DEFAULT_CODES,
        "detection_rules": result.get("detection_rules") or [],
    }


def check_testable(job) -> str | None:
    """Why a job cannot be tested, or None."""
    if job.mode != "app":
        return "Only Win32 app packages can be tested."
    if job.status != "done" or not job.ui:
        return "The package is not finished yet."
    if not job.ui.get("feasible"):
        return "There is no package to test."
    r = job.ui.get("result") or {}
    if (r.get("install_behavior") or "system") == "user":
        return "Apps with install behavior 'User' cannot be tested yet (only SYSTEM installs)."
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
    lines += [f"**{verdict}** · {r.get('os', '')} · {r.get('computer', '')}", ""]
    if r.get("error"):
        lines += [f"**Harness error:** {r['error']}", ""]
    if r.get("issues"):
        lines += ["## Problems", ""] + [f"- {i}" for i in r["issues"]] + [""]
    if r.get("notes"):
        lines += ["## Notes", ""] + [f"- {n}" for n in r["notes"]] + [""]

    def cmd_rows(label: str, c: dict | None) -> list[str]:
        if not c:
            return [f"| {label} | not run | | |"]
        code = "timeout" if c.get("timed_out") else c.get("exit_code")
        return [f"| {label} | {_mark(c.get('interpreted') in ('success', 'softReboot', 'hardReboot'))} {code} "
                f"({c.get('interpreted')}) | {c.get('duration_s')} s | `{str(c.get('command', '')).replace('|', '\\|')}` |"]

    def det_row(label: str, d: dict | None, expected: bool) -> str:
        if not d:
            return f"| {label} | not checked | | |"
        detail = "; ".join(f"{x.get('index')}: {x.get('detail')}" for x in d.get("rules") or []).replace("|", "\\|")
        return f"| {label} | {_mark(bool(d.get('detected')) == expected)} {'detected' if d.get('detected') else 'not detected'} | | {detail} |"

    lines += ["## Steps", "", "| Step | Result | Time | Details |", "|---|---|---|---|",
              det_row("Detection before install", r.get("detection_before"), False),
              *cmd_rows("Install", r.get("install")),
              det_row("Detection after install", r.get("detection_after_install"), True),
              *cmd_rows("Uninstall", r.get("uninstall")),
              det_row("Detection after uninstall", r.get("detection_after_uninstall"), False), ""]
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
        lines += [f"Screenshots of the VM screen are in `logs.zip` under `screenshots/`: {', '.join(r['screenshots'])}. "
                  "Installers running as SYSTEM show their windows on a hidden desktop, so dialogs of a hanging "
                  "install are usually not visible there.", ""]
    lines += ["> Tested by emulating the Intune Management Extension: SYSTEM account, session 0, commands started from "
              "32-bit cmd.exe in the package folder. A real Intune deployment can still differ (policies, user context, reboots).", ""]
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

    async def _run(self, job, run: TestRun) -> None:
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
                spec = build_spec(job.ui["result"])
                if run.image:
                    spec["image"] = run.image
                result = await asyncio.wait_for(
                    plugin.run_test(ctx, run.id, spec, package, out_dir, run.emit), settings.test_max_minutes * 60)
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
        return job.dir / "tests" / f"{run.number:02d}-{run.id}" / "logs.zip"
