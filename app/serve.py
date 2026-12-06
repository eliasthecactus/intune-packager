"""Start the web server. HTTPS by default with a self-signed certificate that renews itself (see app/tls.py).

    python -m app.serve            # HOST (0.0.0.0) and PORT (8000) from the environment
    python -m app.serve --health   # exit 0 when /healthz answers (used by the Docker HEALTHCHECK)

TLS=off serves plain HTTP (behind a reverse proxy). TLS_CERT_FILE/TLS_KEY_FILE use your own certificate.
"""
from __future__ import annotations

import asyncio
import logging
import os
import ssl
import sys
import urllib.request

import uvicorn

from .config import settings
from .tls import Tls

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def _port() -> int:
    try:
        return int(os.environ.get("PORT") or 8000)
    except ValueError:
        raise SystemExit("PORT must be a number") from None


def health() -> int:
    tls = (os.environ.get("TLS") or "self-signed").strip().lower() not in ("off", "false", "0", "no", "http")
    url = f"{'https' if tls else 'http'}://127.0.0.1:{_port()}/healthz"
    ctx = ssl._create_unverified_context() if tls else None  # noqa: S323 - our own self-signed certificate
    try:
        with urllib.request.urlopen(url, timeout=4, context=ctx) as res:
            return 0 if res.status == 200 else 1
    except OSError:
        return 1


async def main() -> None:
    tls = Tls.from_env(settings.data_dir)
    config = uvicorn.Config(
        "app.main:app", host=os.environ.get("HOST") or "0.0.0.0", port=_port(),
        proxy_headers=True, forwarded_allow_ips=os.environ.get("FORWARDED_ALLOW_IPS") or "*",
        ssl_context_factory=(lambda _config, _default: tls.build_context()) if tls else None,
    )
    server = uvicorn.Server(config)
    renew = asyncio.create_task(tls.keep_fresh()) if tls else None
    try:
        await server.serve()
    finally:
        if renew:
            renew.cancel()


if __name__ == "__main__":
    if "--health" in sys.argv:
        sys.exit(health())
    asyncio.run(main())
