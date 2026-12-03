"""FastAPI app: web UI, upload, job status, downloads, shared-key auth."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import re
import shutil
import time
from contextlib import asynccontextmanager
from pathlib import Path, PurePosixPath

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import UploadFile

from . import runners
from .config import settings
from .jobs import JobManager
from .runners import RunnerContext, ssh as runner_ssh
from .store import Store, load_fernet
from .testing import TestManager, check_testable

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("intune-packager")
STATIC = Path(__file__).parent / "static"
COOKIE = "ip_session"
ADMIN_COOKIE = "ip_admin"
manager: JobManager | None = None
store: Store | None = None
tests: TestManager | None = None
LIVE_WATCH_SECONDS = 20  # the live view keeps the runner taking screenshots this long after the last look
_failed_logins: dict[str, list[float]] = {}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global manager, store, tests
    manager = JobManager()
    store = Store(settings.data_dir / "packager.db", load_fernet(settings.secret_key, settings.data_dir))
    tests = TestManager(store)
    manager.tests = tests
    cleanup = asyncio.create_task(manager.cleanup_loop())
    errors = settings.config_errors()
    log.info("Provider: %s%s", settings.provider_summary(), f" (NOT CONFIGURED: {'; '.join(errors)})" if errors else "")
    log.info("Shared key: %s", "required" if settings.shared_key else "disabled")
    log.info("Admin key: %s; runner types: %s", "required" if settings.admin_key else "not set (access key is enough)",
             ", ".join(runners.PLUGINS) or "none")
    yield
    cleanup.cancel()


app = FastAPI(title="Intune Packager", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


# ---------------------------------------------------------------- security
@app.middleware("http")
async def security_headers(request: Request, call_next):
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data: blob:; style-src 'self'; script-src 'self'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    return response


def _session_token() -> str:
    return hmac.new((settings.shared_key or "").encode(), b"intune-packager-session-v1", hashlib.sha256).hexdigest()


def is_authenticated(request: Request) -> bool:
    if not settings.shared_key:
        return True
    cookie = request.cookies.get(COOKIE, "")
    if cookie and hmac.compare_digest(cookie, _session_token()):
        return True
    header = request.headers.get("x-access-key") or request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    return bool(header) and hmac.compare_digest(header.encode(), settings.shared_key.encode())


def require_auth(request: Request) -> None:
    if not is_authenticated(request):
        raise HTTPException(401, "Access key required")


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@app.get("/api/config")
async def config(request: Request):
    errors = settings.config_errors()
    return {
        "auth_required": bool(settings.shared_key),
        "authenticated": is_authenticated(request),
        "provider": settings.provider_summary(),
        "configured": not errors,
        "config_errors": errors,
        "max_upload_mb": settings.max_upload_mb,
        "admin_required": bool(settings.admin_key),
        "admin": is_authenticated(request) and is_admin(request),
        "agent_max_tests": settings.agent_max_tests,
    }


@app.post("/api/login")
async def login(request: Request):
    if not settings.shared_key:
        return {"ok": True}
    ip = _client_ip(request)
    now = time.time()
    recent = [t for t in _failed_logins.get(ip, []) if now - t < 600]
    if len(recent) >= 10:
        raise HTTPException(429, "Too many attempts, try again later")
    try:
        body = await request.json()
    except json.JSONDecodeError:
        body = {}
    key = str(body.get("key", ""))
    if not hmac.compare_digest(key.encode(), settings.shared_key.encode()):
        recent.append(now)
        _failed_logins[ip] = recent
        await asyncio.sleep(1)
        raise HTTPException(401, "Wrong access key")
    _failed_logins.pop(ip, None)
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    secure = settings.cookie_secure == "true" or (settings.cookie_secure == "auto" and is_https)
    resp = JSONResponse({"ok": True})
    resp.set_cookie(COOKIE, _session_token(), httponly=True, samesite="strict", secure=secure, max_age=30 * 24 * 3600)
    return resp


@app.post("/api/logout")
async def logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(COOKIE)
    return resp


# ------------------------------------------------------------------ jobs
def _safe_relpath(name: str) -> PurePosixPath | None:
    name = name.replace("\\", "/").strip()
    parts = [p for p in PurePosixPath(name).parts if p not in ("", ".", "/")]
    if not parts or any(p == ".." or re.search(r'[<>:"|?*\x00-\x1f]', p) for p in parts):
        return None
    if parts[0] == "__MACOSX" or parts[-1] in (".DS_Store", "Thumbs.db", "desktop.ini"):
        return None
    return PurePosixPath(*parts)


@app.post("/api/jobs")
async def create_job(request: Request):
    require_auth(request)
    errors = settings.config_errors()
    if errors:
        raise HTTPException(503, "AI provider not configured: " + "; ".join(errors))
    limit = settings.max_upload_mb * 1024 * 1024
    if int(request.headers.get("content-length") or 0) > limit + 1024 * 1024:
        raise HTTPException(413, f"Upload larger than {settings.max_upload_mb} MB")

    form = await request.form(max_files=10000, max_fields=20000)
    description = str(form.get("description") or "")[:20000]
    mode = "remediation" if form.get("mode") == "remediation" else "app"
    bundle = mode == "app" and str(form.get("bundle_dependencies") or "") in ("1", "true", "on")
    test_runner = str(form.get("test_runner") or "") if mode == "app" else ""
    test_image = str(form.get("test_image") or "") or None
    if test_runner and (not re.fullmatch(r"[0-9a-f]{12}", test_runner) or not tests.runner_choice(test_runner)):
        await form.close()
        raise HTTPException(400, "The selected test runner does not exist")
    if test_image and not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,39}", test_image):
        await form.close()
        raise HTTPException(400, "Invalid image name")
    uploads = [f for f in form.getlist("files") if isinstance(f, UploadFile)]
    try:
        paths = json.loads(str(form.get("paths") or "[]"))
    except json.JSONDecodeError:
        paths = []
    if mode == "remediation" and not description.strip():
        await form.close()
        raise HTTPException(400, "Describe what the remediation should check and fix")
    if not description.strip() and not uploads:
        await form.close()
        raise HTTPException(400, "Upload files or describe what you need (or both)")

    job = manager.new_job(description, mode, bundle, test_runner or None, test_image if test_runner else None)
    source = job.dir / "source"
    total = 0
    try:
        for i, upload in enumerate(uploads):
            rel = _safe_relpath(paths[i] if i < len(paths) and paths[i] else (upload.filename or f"file{i}"))
            if rel is None:
                continue
            target = source / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("wb") as out:
                while chunk := await upload.read(1024 * 1024):
                    total += len(chunk)
                    if total > limit:
                        raise HTTPException(413, f"Upload larger than {settings.max_upload_mb} MB")
                    out.write(chunk)
    except HTTPException:
        shutil.rmtree(job.dir, ignore_errors=True)
        manager.jobs.pop(job.id, None)
        raise
    finally:
        await form.close()

    count = sum(1 for p in source.rglob("*") if p.is_file())
    job.emit("step", f"Received {count} file(s), {total / 1024 / 1024:.1f} MB" if count else "No files - working from the description")
    manager.start(job)
    return {"id": job.id}


def _job(request: Request, job_id: str):
    require_auth(request)
    job = manager.jobs.get(job_id) if re.fullmatch(r"[0-9a-f]{32}", job_id) else None
    if not job:
        raise HTTPException(404, "Job not found (jobs expire after a while)")
    return job


@app.get("/api/jobs/{job_id}")
async def job_status(request: Request, job_id: str, since: int = 0):
    return _job(request, job_id).public(max(0, since))


@app.get("/api/jobs/{job_id}/download")
async def job_download(request: Request, job_id: str):
    job = _job(request, job_id)
    if not job.zip_path or not job.zip_path.is_file():
        raise HTTPException(404, "No download available")
    return FileResponse(job.zip_path, media_type="application/zip", filename=job.zip_path.name)


@app.get("/api/jobs/{job_id}/logo")
async def job_logo(request: Request, job_id: str):
    job = _job(request, job_id)
    if not job.logo_path or not job.logo_path.is_file():
        raise HTTPException(404, "No logo")
    return FileResponse(job.logo_path, media_type="image/png")


# ---------------------------------------------------------------- admin
def _admin_token() -> str:
    return hmac.new((settings.admin_key or "").encode(), b"intune-packager-admin-v1", hashlib.sha256).hexdigest()


def is_admin(request: Request) -> bool:
    if not settings.admin_key:
        return True  # the access key (if any) protects everything
    cookie = request.cookies.get(ADMIN_COOKIE, "")
    if cookie and hmac.compare_digest(cookie, _admin_token()):
        return True
    header = request.headers.get("x-admin-key", "")
    return bool(header) and hmac.compare_digest(header.encode(), settings.admin_key.encode())


def require_admin(request: Request) -> None:
    require_auth(request)
    if not is_admin(request):
        raise HTTPException(403, "Admin key required")


def _check_rate(key: str) -> list[float]:
    now = time.time()
    recent = [t for t in _failed_logins.get(key, []) if now - t < 600]
    if len(recent) >= 10:
        raise HTTPException(429, "Too many attempts, try again later")
    return recent


@app.post("/api/admin/login")
async def admin_login(request: Request):
    require_auth(request)
    if not settings.admin_key:
        return {"ok": True}
    rate_key = "admin:" + _client_ip(request)
    recent = _check_rate(rate_key)
    try:
        body = await request.json()
    except json.JSONDecodeError:
        body = {}
    if not hmac.compare_digest(str(body.get("key", "")).encode(), settings.admin_key.encode()):
        recent.append(time.time())
        _failed_logins[rate_key] = recent
        await asyncio.sleep(1)
        raise HTTPException(401, "Wrong admin key")
    _failed_logins.pop(rate_key, None)
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    secure = settings.cookie_secure == "true" or (settings.cookie_secure == "auto" and is_https)
    resp = JSONResponse({"ok": True})
    # short-lived on purpose: the settings page holds credentials for other machines
    resp.set_cookie(ADMIN_COOKIE, _admin_token(), httponly=True, samesite="strict", secure=secure, max_age=8 * 3600)
    return resp


@app.post("/api/admin/logout")
async def admin_logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(ADMIN_COOKIE)
    return resp


# ---------------------------------------------------------------- runners
def _public_runner(r: dict) -> dict:
    plugin = runners.get(r["type"])
    full = store.get_runner(r["id"], with_secrets=True) or {}
    secret_names = sorted(k for k in (full.get("secrets") or {}) if k != "private_key")
    return {
        "id": r["id"], "type": r["type"], "type_label": plugin.label if plugin else f"{r['type']} (not installed)",
        "available": plugin is not None, "name": r["name"], "config": r["config"], "secrets_set": secret_names,
        "public_key": r["public_key"], "key_fingerprint": runner_ssh.fingerprint(r["public_key"]) if r["public_key"] else None,
        "host_keys": {k: runner_ssh.fingerprint(v) for k, v in (r["host_keys"] or {}).items()},
        "status": r["status"], "summary": plugin.summary(r["config"]) if plugin else "",
        "slots": plugin.slots(r["config"]) if plugin else 0, "updated": r["updated"],
    }


def _runner_or_404(runner_id: str, with_secrets: bool = False) -> dict:
    r = store.get_runner(runner_id, with_secrets) if re.fullmatch(r"[0-9a-f]{12}", runner_id) else None
    if not r:
        raise HTTPException(404, "Runner not found")
    return r


async def _body(request: Request) -> dict:
    try:
        body = await request.json()
    except json.JSONDecodeError as exc:
        raise HTTPException(400, "JSON body expected") from exc
    if not isinstance(body, dict):
        raise HTTPException(400, "JSON object expected")
    return body


@app.get("/api/runner-types")
async def runner_types(request: Request):
    require_admin(request)
    return [p.describe() for p in runners.PLUGINS.values()]


@app.get("/api/runners")
async def list_runners(request: Request):
    require_admin(request)
    return [_public_runner(r) for r in store.list_runners()]


@app.post("/api/runners")
async def create_runner(request: Request):
    require_admin(request)
    body = await _body(request)
    plugin = runners.get(str(body.get("type", "")))
    if not plugin:
        raise HTTPException(400, "Unknown runner type")
    name = str(body.get("name") or "").strip()[:80]
    if not name:
        raise HTTPException(400, "Name is required")
    config, secrets, problems = plugin.split_config(body.get("values") or {})
    if problems:
        raise HTTPException(400, "; ".join(problems))
    public_key = None
    if plugin.uses_ssh_key:
        secrets["private_key"], public_key = runner_ssh.generate_keypair(f"intune-packager/{re.sub(r'[^\w.-]+', '-', name)}")
    return _public_runner(store.create_runner(plugin.type_id, name, config, secrets, public_key))


@app.put("/api/runners/{runner_id}")
async def update_runner(request: Request, runner_id: str):
    require_admin(request)
    current = _runner_or_404(runner_id, with_secrets=True)
    plugin = runners.get(current["type"])
    if not plugin:
        raise HTTPException(400, "This runner type is not installed on the server")
    body = await _body(request)
    name = str(body.get("name") or current["name"]).strip()[:80]
    config, secrets, problems = plugin.split_config(body.get("values") or {}, current["secrets"])
    if problems:
        raise HTTPException(400, "; ".join(problems))
    return _public_runner(store.update_runner(runner_id, name=name, config=config, secrets=secrets))


@app.delete("/api/runners/{runner_id}")
async def delete_runner(request: Request, runner_id: str):
    require_admin(request)
    _runner_or_404(runner_id)
    store.delete_runner(runner_id)
    return {"ok": True}


@app.post("/api/runners/{runner_id}/check")
async def check_runner(request: Request, runner_id: str):
    require_admin(request)
    r = _runner_or_404(runner_id, with_secrets=True)
    plugin = runners.get(r["type"])
    if not plugin:
        raise HTTPException(400, "This runner type is not installed on the server")
    ctx = RunnerContext(r, lambda keys: store.update_runner(runner_id, host_keys=keys))
    try:
        res = await asyncio.wait_for(plugin.check(ctx), 150)
    except asyncio.TimeoutError:
        res = runners.CheckResult(False, "The check timed out")
    except Exception as exc:  # a broken target must not break the settings page
        log.exception("runner check failed")
        res = runners.CheckResult(False, f"{type(exc).__name__}: {exc}")
    status = {"online": res.online, "message": res.message, "warnings": res.warnings,
              "capabilities": res.capabilities, "checked": time.time()}
    return _public_runner(store.update_runner(runner_id, status=status))


@app.post("/api/runners/{runner_id}/forget-host-keys")
async def forget_host_keys(request: Request, runner_id: str):
    require_admin(request)
    _runner_or_404(runner_id)
    return _public_runner(store.update_runner(runner_id, host_keys={}))


@app.get("/api/runners/{runner_id}/setup-script")
async def runner_setup_script(request: Request, runner_id: str):
    require_admin(request)
    r = _runner_or_404(runner_id, with_secrets=True)
    plugin = runners.get(r["type"])
    script = plugin.setup_script(RunnerContext(r, lambda _k: None)) if plugin else None
    if not script:
        raise HTTPException(404, "This runner type has no setup script")
    return Response(script, media_type="text/plain; charset=utf-8")


# ------------------------------------------------------------------ tests
@app.get("/api/test-runners")
async def test_runners(request: Request):
    """Runners a user can pick for a test (no connection details)."""
    require_auth(request)
    out = []
    for r in store.list_runners():
        plugin = runners.get(r["type"])
        if plugin:
            st = r["status"] or {}
            images = [i.get("name") for i in ((st.get("capabilities") or {}).get("images") or []) if isinstance(i, dict)]
            out.append({"id": r["id"], "name": r["name"], "type_label": plugin.label, "online": bool(st.get("online")),
                        "message": st.get("message") or "Not checked yet", "checked": st.get("checked"),
                        "images": images, "default_image": (r["config"] or {}).get("image") if images else None})
    return out


@app.post("/api/jobs/{job_id}/tests")
async def start_test(request: Request, job_id: str):
    job = _job(request, job_id)
    body = await _body(request)
    try:
        run = tests.start(job, str(body.get("runner_id") or ""), str(body.get("image") or "") or None)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return run.public()


@app.get("/api/jobs/{job_id}/tests")
async def list_tests(request: Request, job_id: str, watch: str = ""):
    job = _job(request, job_id)
    watched = set(watch.split(",")) if watch else set()
    for t in job.tests:  # the page shows the live view of these tests: keep taking screenshots
        if t.id in watched and t.status in ("queued", "running"):
            t.watched_until = time.time() + LIVE_WATCH_SECONDS
    return {"testable": check_testable(job) is None, "reason": check_testable(job),
            "tests": [t.public() for t in job.tests]}


@app.get("/api/jobs/{job_id}/tests/{test_id}/screen")
async def test_screen(request: Request, job_id: str, test_id: str):
    """The latest screenshot of a running test (live view). Asking for it keeps the runner taking screenshots."""
    job = _job(request, job_id)
    run = next((t for t in job.tests if t.id == test_id), None)
    if not run:
        raise HTTPException(404, "No such test")
    if run.status in ("queued", "running"):
        run.watched_until = time.time() + LIVE_WATCH_SECONDS
    if not run.screen:
        return Response(status_code=204, headers={"Cache-Control": "no-store"})
    return Response(run.screen, media_type="image/png", headers={"Cache-Control": "private, max-age=3600"})


@app.get("/api/jobs/{job_id}/tests/{test_id}/logs")
async def test_logs(request: Request, job_id: str, test_id: str):
    job = _job(request, job_id)
    run = next((t for t in job.tests if t.id == test_id), None)
    path = tests.logs_path(job, run) if run else None
    if not path or not path.is_file():
        raise HTTPException(404, "No logs")
    return FileResponse(path, media_type="application/zip", filename=f"test-{run.number:02d}-logs.zip")


@app.get("/healthz")
async def health():
    return {"ok": True}


@app.get("/")
async def index():
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})


app.mount("/static", StaticFiles(directory=STATIC), name="static")
