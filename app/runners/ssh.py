"""SSH helpers shared by runner plugins: key generation, host-key pinning, commands, file transfer."""
from __future__ import annotations

import asyncio
import base64
import html
import json
import re
import time
from pathlib import Path

import asyncssh

from .base import RunnerContext, RunnerError

CONNECT_TIMEOUT = 20


def generate_keypair(comment: str) -> tuple[str, str]:
    """(private key in OpenSSH format, public key line)."""
    key = asyncssh.generate_private_key("ssh-ed25519", comment=comment)
    return key.export_private_key().decode(), key.export_public_key().decode().strip()


def fingerprint(public_key_line: str) -> str:
    """Fingerprint of a pinned SSH host key, or of a pinned TLS certificate (PEM)."""
    if public_key_line.startswith("-----BEGIN CERTIFICATE"):
        import hashlib
        import ssl
        digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(public_key_line)).hexdigest().upper()
        return "SHA256 " + ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))
    try:
        return asyncssh.import_public_key(public_key_line).get_fingerprint()
    except (asyncssh.KeyImportError, ValueError):
        return "?"


async def connect(ctx: RunnerContext, host: str, port: int, username: str, pin_name: str,
                  password: str | None = None) -> asyncssh.SSHClientConnection:
    """Connect with the runner's key. The host key is pinned on first contact (trust on first use)
    and must match on every later connection."""
    keys = []
    if ctx.secrets.get("private_key"):
        keys.append(asyncssh.import_private_key(ctx.secrets["private_key"]))
    pinned = ctx.host_keys.get(pin_name)
    known_hosts = ([asyncssh.import_public_key(pinned)], [], []) if pinned else None
    try:
        conn = await asyncssh.connect(
            host, port=port, username=username, client_keys=keys, password=password or None,
            known_hosts=known_hosts, connect_timeout=CONNECT_TIMEOUT, keepalive_interval=30,
            preferred_auth=("publickey", "password") if password else ("publickey",),
            # only the runner's own key and pinned host key: nothing from ~/.ssh (keys, config, agent, X.509)
            config=[], agent_path=None, x509_trusted_certs=None, x509_trusted_cert_paths=[],
        )
    except asyncssh.HostKeyNotVerifiable as exc:
        raise RunnerError(
            f"The host key of {host} has changed. If the machine was reinstalled, use 'Forget host key' "
            f"in the runner settings; otherwise someone may be intercepting the connection. ({exc})") from exc
    except asyncssh.PermissionDenied as exc:
        raise RunnerError(f"{username}@{host} refused the login. Is the public key of this runner in "
                          "administrators_authorized_keys (admins) or the user's authorized_keys?") from exc
    except (OSError, asyncio.TimeoutError, asyncssh.Error) as exc:
        raise RunnerError(f"Cannot reach {host}:{port}: {exc}") from exc
    if not pinned:
        server_key = conn.get_server_host_key()
        if server_key is not None:
            ctx.pin_host_key(pin_name, server_key.export_public_key().decode().strip())
    return conn


async def wait_for_ssh(ctx: RunnerContext, host: str, port: int, username: str, pin_name: str,
                       password: str | None, timeout: int) -> asyncssh.SSHClientConnection:
    deadline = time.monotonic() + timeout
    last: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return await connect(ctx, host, port, username, pin_name, password)
        except RunnerError as exc:
            if "host key" in str(exc) or "refused the login" in str(exc):
                raise
            last = exc
            await asyncio.sleep(10)
    raise RunnerError(f"{host} did not come back within {timeout // 60} minutes: {last}")


# Progress records ("Preparing modules for first use") go to stderr as CLIXML over SSH and can even turn
# the exit code non-zero when the remote shell is PowerShell: switch them off in every script.
PS_PREAMBLE = "$ProgressPreference = 'SilentlyContinue'\n"


def powershell(script: str) -> str:
    """A command line that runs a PowerShell script through cmd.exe without any quoting problems."""
    encoded = base64.b64encode((PS_PREAMBLE + script).encode("utf-16-le")).decode()
    return f"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}"


async def run(conn: asyncssh.SSHClientConnection, command: str, timeout: int = 120) -> tuple[int, str, str]:
    try:
        res = await conn.run(command, check=False, timeout=timeout)
    except asyncssh.TimeoutError as exc:
        raise RunnerError(f"command timed out after {timeout} s") from exc
    except (OSError, asyncssh.Error) as exc:
        raise RunnerError(f"SSH command failed: {exc}") from exc
    code = res.exit_status if res.exit_status is not None else -1
    return code, str(res.stdout or ""), readable_stderr(str(res.stderr or ""))


_CLIXML_OBJS = re.compile(r"<Objs\b.*?(?:</Objs>|$)", re.S)
_CLIXML_TEXT = re.compile(r'<S S="(?:Error|Warning|Information|Verbose|Debug)">(.*?)</S>', re.S)
_CLIXML_CHAR = re.compile(r"_x([0-9A-Fa-f]{4})_")


def readable_stderr(text: str) -> str:
    """Windows PowerShell writes its stderr streams as CLIXML when it is not attached to a console.
    Keep only the error, warning and information texts; progress records are dropped."""
    if "#< CLIXML" not in text:
        return text

    def objs(m: re.Match) -> str:
        return "".join(_CLIXML_CHAR.sub(lambda c: chr(int(c.group(1), 16)), html.unescape(t))
                       for t in _CLIXML_TEXT.findall(m.group(0)))

    text = _CLIXML_OBJS.sub(objs, text.replace("#< CLIXML", ""))
    return "\n".join(line.rstrip() for line in text.splitlines() if line.strip())


def last_json(text: str) -> dict:
    """PowerShell may print noise (CLIXML progress, warnings); the result is the last JSON line."""
    for line in reversed(text.strip().splitlines()):
        line = line.strip().lstrip("\ufeff")
        if line.startswith("{"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    raise RunnerError("unexpected output from the test machine: " + (text.strip()[-500:] or "(empty)"))


def _sftp_paths(windows_path: str) -> list[str]:
    p = windows_path.replace("\\", "/")
    return ["/" + p, p]  # Windows OpenSSH accepts /C:/x; some builds only C:/x


async def put(conn: asyncssh.SSHClientConnection, local: Path, windows_path: str) -> None:
    async with conn.start_sftp_client() as sftp:
        last: Exception | None = None
        for remote in _sftp_paths(windows_path):
            try:
                await sftp.put(str(local), remote)
                return
            except (OSError, asyncssh.SFTPError) as exc:
                last = exc
        raise RunnerError(f"upload of {local.name} failed: {last}")


async def get(conn: asyncssh.SSHClientConnection, windows_path: str, local: Path) -> bool:
    async with conn.start_sftp_client() as sftp:
        for remote in _sftp_paths(windows_path):
            try:
                await sftp.get(remote, str(local))
                return True
            except (OSError, asyncssh.SFTPError):
                continue
    return False
