"""In-memory job tracking, background execution and cleanup."""
from __future__ import annotations

import asyncio
import logging
import shutil
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .agent import PackagingAgent, Workspace
from .config import settings
from .llm import LLMError
from .output import build_deliverable
from .remediation import RemediationAgent, build_remediation_deliverable
from .testing import AgentTester

log = logging.getLogger(__name__)


@dataclass
class Job:
    id: str
    dir: Path
    description: str
    mode: str = "app"  # app | remediation
    bundle_dependencies: bool = False
    test_runner_id: str | None = None  # the AI tests the package on this runner while packaging
    test_image: str | None = None
    created: float = field(default_factory=time.time)
    status: str = "queued"  # queued | running | done | failed
    events: list[dict] = field(default_factory=list)
    ui: dict | None = None
    error: str | None = None
    usage: dict | None = None
    zip_path: Path | None = None
    logo_path: Path | None = None
    finished: float | None = None
    tests: list = field(default_factory=list)  # testing.TestRun

    def emit(self, kind: str, message: str) -> None:
        self.events.append({"i": len(self.events), "t": round(time.time() - self.created, 1), "type": kind, "msg": message})

    def public(self, since: int = 0) -> dict:
        data = {
            "id": self.id,
            "mode": self.mode,
            "status": self.status,
            "events": self.events[since:],
            "next": len(self.events),
            "error": self.error,
            "usage": self.usage,
            "elapsed": round((self.finished or time.time()) - self.created),
        }
        if self.status == "done" and self.ui:
            data["result"] = self.ui
        return data


class JobManager:
    def __init__(self) -> None:
        self.jobs: dict[str, Job] = {}
        self.sem = asyncio.Semaphore(max(1, settings.max_concurrent_jobs))
        self.root = settings.data_dir / "jobs"
        self.root.mkdir(parents=True, exist_ok=True)
        self._tasks: set[asyncio.Task] = set()
        self.tests = None  # testing.TestManager, set by the app

    def new_job(self, description: str, mode: str = "app", bundle_dependencies: bool = False,
                test_runner_id: str | None = None, test_image: str | None = None) -> Job:
        job_id = uuid.uuid4().hex
        job = Job(id=job_id, dir=self.root / job_id, description=description, mode=mode,
                  bundle_dependencies=bundle_dependencies, test_runner_id=test_runner_id, test_image=test_image)
        Workspace(job.dir)  # creates folders
        self.jobs[job_id] = job
        return job

    def start(self, job: Job) -> None:
        task = asyncio.create_task(self._run(job))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _run(self, job: Job) -> None:
        if self.sem.locked():
            job.emit("step", "Waiting for a free slot")
        async with self.sem:
            job.status = "running"
            ws = Workspace(job.dir)
            remediation = job.mode == "remediation"
            if remediation:
                agent = RemediationAgent(ws, job.emit, settings.agent_max_steps)
            else:
                tester = AgentTester.for_job(self.tests, job, settings.agent_max_tests)
                agent = PackagingAgent(ws, job.emit, settings.agent_max_steps, allow_bundle=job.bundle_dependencies,
                                       tester=tester)
            try:
                files = await agent.prepare()
                result = await agent.run(job.description, files)
                if remediation:
                    job.emit("step", "Building scripts and documentation")
                    zip_path, ui = await asyncio.to_thread(build_remediation_deliverable, result, ws.output)
                else:
                    agent.fallback_logo()
                    if agent.tester is not None and result.get("feasible"):
                        result["verification"] = agent.tester.verification(result)
                    job.emit("step", "Building package and documentation")
                    zip_path, ui = await asyncio.to_thread(build_deliverable, result, ws.source, ws.output, ws.logo, job.id)
                    job.logo_path = ws.output / "logo.png" if ws.logo else None
                job.zip_path = zip_path
                job.ui = ui
                if self.tests is not None and job.tests:
                    await asyncio.to_thread(self.tests.add_finished_to_zip, job)
                job.status = "done"
                ready = "Scripts ready" if remediation else "Package ready"
                job.emit("done", ready if ui["feasible"] else "Finished - see explanation")
            except LLMError as exc:
                job.status, job.error = "failed", str(exc)
                job.emit("error", str(exc))
            except Exception as exc:
                log.exception("job %s failed", job.id)
                job.status, job.error = "failed", f"Internal error: {type(exc).__name__}: {exc}"
                job.emit("error", job.error)
            finally:
                if agent.session is not None:
                    job.usage = agent.session.usage.as_dict()
                job.finished = time.time()
                # the uploaded/extracted content is no longer needed once the zip exists
                shutil.rmtree(ws.work, ignore_errors=True)

    async def cleanup_loop(self) -> None:
        while True:
            try:
                cutoff = time.time() - settings.job_ttl_hours * 3600
                for job_id, job in list(self.jobs.items()):
                    if job.created < cutoff and job.status in ("done", "failed"):
                        shutil.rmtree(job.dir, ignore_errors=True)
                        self.jobs.pop(job_id, None)
                for d in self.root.iterdir():  # leftovers from previous runs
                    if d.is_dir() and d.name not in self.jobs and d.stat().st_mtime < cutoff:
                        shutil.rmtree(d, ignore_errors=True)
            except Exception:
                log.exception("cleanup failed")
            await asyncio.sleep(900)
