"""Proxmox VE runner: every test runs in a fresh clone of a Windows template VM.

The packager only talks to the Proxmox API with an API token, nothing is installed on the node. Per test it
uploads the package as a small ISO, clones the template (linked clone by default) into a pool, attaches the
ISO as a CD, starts the clone, runs the same PowerShell harness as the other runners through the QEMU guest
agent, reads the result and deletes the clone and the ISO.
"""
from __future__ import annotations

import asyncio
import base64
import io
import json
import re
import ssl
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx

from . import ssh
from .base import CheckResult, Emit, Field, Live, RunnerContext, RunnerError, RunnerPlugin, add_screenshots

HERE = Path(__file__).parent
HARNESS = HERE / "harness" / "Invoke-PackageTest.ps1"
# The bootstrap (find the package CD, copy it, start the harness) is the one of the VM host helper
BOOTSTRAP = re.search(r'^BOOTSTRAP = r"""(.*?)"""', (HERE / "vmhost" / "ip-vmhost").read_text(encoding="utf-8"),
                      re.S | re.M).group(1)
GUEST_DIR = r"C:\ProgramData\IntunePackagerRunner"
GUEST_PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
TEMPLATE_LINE = re.compile(r"^\s*([a-z0-9][a-z0-9._-]{0,39})\s*[=:]\s*(\d{3,9})\b\s*(.*?)\s*$")
TOKEN_ID = re.compile(r"^[^@\s!]+@[^@\s!]+![A-Za-z0-9._-]+$")
POLL_SECONDS = 5
TASK_POLL_SECONDS = 2
RESTART_MINUTES = 10  # extra time per Windows restart during a test
MAX_RESTARTS = 3
LOG_CHUNK = 12_000_000  # base64 characters per file-read (Proxmox returns at most 16 MiB)
TRANSPORT: httpx.AsyncBaseTransport | None = None  # tests plug a fake Proxmox in here

LOGS_TO_BASE64 = r"""
$ErrorActionPreference = 'Stop'
$zip = '@ZIP@'
if (-not (Test-Path -LiteralPath $zip)) { '{"parts":0}'; return }
$b = [Convert]::ToBase64String([IO.File]::ReadAllBytes($zip))
$n = [int][Math]::Ceiling($b.Length / @CHUNK@)
for ($i = 0; $i -lt $n; $i++) {
    $len = [Math]::Min(@CHUNK@, $b.Length - $i * @CHUNK@)
    [IO.File]::WriteAllText("$zip.b64.$i", $b.Substring($i * @CHUNK@, $len))
}
'{"parts":' + $n + '}'
"""

SETUP_SCRIPT = r"""#!/bin/bash
# Intune Packager: Proxmox VE setup for the test runner "@@NAME@@"
# Run once as root on the node that holds the Windows template VMs (after creating them). It creates two roles, a
# user with an API token and a pool for the test VMs, and gives the token only what the tests need:
# read and clone the templates (nothing else on them), configure, start and delete the clones in the pool,
# use their guest agent, and upload/delete the package ISOs. Review it before running.
set -euo pipefail

POOL='@@POOL@@'
TEMPLATES='@@TEMPLATES@@'      # template VM IDs: the token may only read and clone them
ISO_STORAGE='@@ISO_STORAGE@@'
CLONE_STORAGE='@@CLONE_STORAGE@@'  # only for full clones
BRIDGE='@@BRIDGE@@'
PVE_USER='ipr-packager@pve'
TOKEN='packager'

PRIVS="VM.Allocate VM.Clone VM.Audit VM.PowerMgmt VM.Config.CDROM VM.Config.Disk VM.Config.Network VM.Config.Options"
PRIVS="$PRIVS Datastore.AllocateSpace Datastore.AllocateTemplate Datastore.Audit Pool.Audit"
ALL=$(pveum role list --output-format json)
if grep -q 'VM.GuestAgent.Unrestricted' <<<"$ALL"; then
  PRIVS="$PRIVS VM.GuestAgent.Audit VM.GuestAgent.FileRead VM.GuestAgent.Unrestricted"  # Proxmox VE 9
else
  PRIVS="$PRIVS VM.Monitor"  # Proxmox VE 8: guest agent commands need VM.Monitor
fi
if grep -q 'SDN.Use' <<<"$ALL"; then PRIVS="$PRIVS SDN.Use"; fi

pveum role add IntunePackager --privs "$PRIVS" 2>/dev/null || pveum role modify IntunePackager --privs "$PRIVS"
pveum role add IntunePackagerClone --privs "VM.Audit VM.Clone" 2>/dev/null || pveum role modify IntunePackagerClone --privs "VM.Audit VM.Clone"
pveum pool add "$POOL" --comment "Intune Packager test VMs" 2>/dev/null || true
pveum user add "$PVE_USER" --comment "Intune Packager test runner" 2>/dev/null || true
pveum acl modify "/pool/$POOL" --users "$PVE_USER" --roles IntunePackager

STORAGES="$ISO_STORAGE $CLONE_STORAGE"
BRIDGES="$BRIDGE"
for id in $TEMPLATES; do
  pveum acl modify "/vms/$id" --users "$PVE_USER" --roles IntunePackagerClone
  CFG=$(qm config "$id")
  # storages of the template disks (linked clones live there) and its network bridges
  STORAGES="$STORAGES $(grep -E '^(scsi|virtio|sata|ide|efidisk|tpmstate)[0-9]+: ' <<<"$CFG" | grep -v 'media=cdrom' | sed -E 's/^[a-z]+[0-9]+: ([^:,]+):.*/\1/' | tr '\n' ' ')"
  BRIDGES="$BRIDGES $(grep -E '^net[0-9]+: ' <<<"$CFG" | sed -nE 's/.*bridge=([^,]+).*/\1/p' | tr '\n' ' ')"
done
for s in $(tr ' ' '\n' <<<"$STORAGES" | sort -u); do
  [ -n "$s" ] && [ "$s" != "none" ] && pveum acl modify "/storage/$s" --users "$PVE_USER" --roles IntunePackager
done
for b in $(tr ' ' '\n' <<<"$BRIDGES" | sort -u); do
  [ -n "$b" ] && pveum acl modify "/sdn/zones/localnetwork/$b" --users "$PVE_USER" --roles IntunePackager 2>/dev/null || true
done

if pveum user token list "$PVE_USER" --output-format json | grep -q "\"tokenid\":\"$TOKEN\""; then
  echo "The token $PVE_USER!$TOKEN exists already. For a new secret: pveum user token remove $PVE_USER $TOKEN, then run this again."
else
  # privilege separation off: the token has the permissions of the user above, nothing more
  pveum user token add "$PVE_USER" "$TOKEN" --privsep 0 --comment "Intune Packager"
  echo
  echo "Token ID: $PVE_USER!$TOKEN"
  echo "Copy the secret (value) above into the runner settings. Proxmox shows it only once."
fi
"""


class ApiError(RunnerError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def parse_templates(text: str) -> list[dict]:
    """'win11-bare = 9000  Windows 11, nothing extra' per line -> [{name, vmid, description}]"""
    out = []
    for line in str(text or "").splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        m = TEMPLATE_LINE.match(line)
        if not m:
            raise ValueError(f"cannot read the template line {line.strip()!r} (expected: name = VM ID description)")
        out.append({"name": m.group(1), "vmid": int(m.group(2)), "description": m.group(3)})
    return out


def vm_name(run_id: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", f"ipr-{run_id}".lower()).strip("-")[:60]


def build_iso(target: Path, run_id: str, files: dict[str, Path]) -> None:
    """The package CD: Joliet names for Windows, a marker file with the run ID, volume label IPRTEST."""
    import pycdlib

    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, vol_ident="IPRTEST")
    marker = run_id.encode()
    iso.add_fp(io.BytesIO(marker), len(marker), "/IPRRUN.TXT;1", joliet_path="/ipr-run.txt")
    for i, (name, path) in enumerate(files.items()):
        iso.add_file(str(path), f"/F{i}.BIN;1", joliet_path=f"/{name}")
    iso.write(str(target))
    iso.close()


def pinned_context(pem: str) -> ssl.SSLContext:
    """Trust exactly the pinned certificate (Proxmox nodes usually have a self-signed one)."""
    ctx = ssl.create_default_context(cadata=pem)
    ctx.check_hostname = False
    ctx.verify_flags |= getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    return ctx


def server_certificate(api_url: str) -> str:
    parts = urlsplit(api_url)
    return ssl.get_server_certificate((parts.hostname, parts.port or 8006), timeout=15)


def _ps_args(script: str) -> list[str]:
    encoded = base64.b64encode((ssh.PS_PREAMBLE + script).encode("utf-16-le")).decode()
    return [GUEST_PS, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded]


class Api:
    """Proxmox VE API with an API token."""

    def __init__(self, ctx: RunnerContext):
        url = str(ctx.value("api_url") or "").rstrip("/")
        self.base = url + "/api2/json"
        self.node = str(ctx.value("node"))
        verify: ssl.SSLContext | bool = True
        if TRANSPORT is None and ctx.value("tls", "pin") == "pin":
            pem = ctx.host_keys.get("tls")
            if not pem:
                raise RunnerError("The Proxmox certificate is not pinned yet: check the runner connection first.")
            verify = pinned_context(pem)
        if not ctx.value("token_secret"):
            raise RunnerError("No API token secret yet: run the setup script (below the settings), then paste the "
                              "secret it prints into the runner settings.")
        auth = f"PVEAPIToken={ctx.value('token_id')}={ctx.value('token_secret')}"
        self.client = httpx.AsyncClient(headers={"Authorization": auth}, verify=verify, timeout=60, transport=TRANSPORT)

    async def close(self) -> None:
        await self.client.aclose()

    def vm(self, vmid: int) -> str:
        return f"/nodes/{self.node}/qemu/{vmid}"

    async def call(self, method: str, path: str, *, timeout: float = 60, **kw):
        try:
            res = await self.client.request(method, self.base + path, timeout=timeout, **kw)
        except httpx.ConnectError as exc:
            if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                raise RunnerError("The Proxmox server presented a different TLS certificate than the pinned one. If it was "
                                  "renewed, forget the saved certificate in the runner settings and check again.") from exc
            raise RunnerError(f"Proxmox API not reachable: {exc}") from exc
        except httpx.HTTPError as exc:
            raise RunnerError(f"Proxmox API request failed: {type(exc).__name__}: {exc}") from exc
        if res.status_code == 401:
            raise ApiError(401, "Proxmox rejected the API token (401): check the token ID and the secret.")
        if res.status_code >= 300:
            detail = res.reason_phrase or ""
            try:
                errors = (res.json() or {}).get("errors")
                if errors:
                    detail += " " + "; ".join(f"{k}: {v}" for k, v in errors.items())
            except ValueError:
                pass
            raise ApiError(res.status_code, f"{detail.strip() or res.status_code} ({method} {path.split('?')[0]})")
        return (res.json() or {}).get("data")

    async def wait_task(self, upid, what: str, timeout: float = 900) -> None:
        if not isinstance(upid, str) or not upid.startswith("UPID:"):
            return  # synchronous call
        node = upid.split(":")[1]
        deadline = time.monotonic() + timeout
        while True:
            st = await self.call("GET", f"/nodes/{node}/tasks/{quote(upid, safe='')}/status") or {}
            if st.get("status") == "stopped":
                exit_status = str(st.get("exitstatus") or "")
                if exit_status != "OK" and not exit_status.startswith("WARNINGS"):
                    raise RunnerError(f"{what} failed: {exit_status or 'unknown error'}")
                return
            if time.monotonic() > deadline:
                raise RunnerError(f"{what} did not finish within {int(timeout // 60)} minutes")
            await asyncio.sleep(TASK_POLL_SECONDS)

    # ------------------------------------------------------------ guest agent
    async def exec(self, vmid: int, args: list[str], timeout: float) -> tuple[int, str, str]:
        data = await self.call("POST", f"{self.vm(vmid)}/agent/exec", json={"command": args}) or {}
        pid = data.get("pid")
        if pid is None:
            raise RunnerError("the guest agent did not start the command")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            st = await self.call("GET", f"{self.vm(vmid)}/agent/exec-status", params={"pid": pid}) or {}
            if st.get("exited"):
                code = st.get("exitcode")
                return (int(code) if code is not None else -1), str(st.get("out-data") or ""), ssh.readable_stderr(str(st.get("err-data") or ""))
            await asyncio.sleep(0.5)
        raise RunnerError(f"a command in the VM did not finish within {int(timeout)} s")

    async def read_text(self, vmid: int, path: str) -> str | None:
        try:
            data = await self.call("GET", f"{self.vm(vmid)}/agent/file-read", params={"file": path}, timeout=300) or {}
        except ApiError:
            return None
        return str(data.get("content") or "")

    async def read_binary(self, vmid: int, path: str) -> bytes | None:
        """Binary files go through base64 text files in the guest (file-read returns text, max. 16 MiB)."""
        script = LOGS_TO_BASE64.replace("@ZIP@", path.replace("'", "''")).replace("@CHUNK@", str(LOG_CHUNK))
        code, out, err = await self.exec(vmid, _ps_args(script), 300)
        parts = int(ssh.last_json(out).get("parts") or 0) if code == 0 else 0
        if not parts:
            return None
        chunks = []
        for i in range(parts):
            text = await self.read_text(vmid, f"{path}.b64.{i}")
            if text is None:
                return None
            chunks.append(text.strip())
        return base64.b64decode("".join(chunks))


class ProxmoxRunner(RunnerPlugin):
    type_id = "proxmox"
    label = "Proxmox VE"
    icon = "server"
    uses_ssh_key = False
    description = ("Every test runs in a fresh clone of a Windows template VM on your Proxmox VE cluster, deleted "
                   "afterwards. Only the Proxmox API is used (API token), nothing is installed on the nodes.")
    setup_info = {
        "intro": "Run the setup script once as root on the Proxmox node with the Windows template VMs, after creating them. "
                 "It creates a pool, roles and an API token that can only manage the test VMs in that pool. Paste the token secret "
                 "it prints into the runner settings.",
        "label": "Setup script (bash, run as root on the Proxmox node)", "ext": "sh",
    }
    trust_text = ("Check the connection. On first contact the certificate of the Proxmox API is pinned (unless you chose "
                  "verification against trusted CAs); later connections must present the same certificate.")
    requirements = [
        "Proxmox VE 8 or 9, API reachable from the packager (port 8006)",
        "Windows template VMs with the QEMU guest agent and the guest agent option on (e.g. the Packer images of "
        "vmhost/packer, imported with qm importdisk)",
        "For user-context tests: a standard user with autologon in the template",
        "An ISO storage on the node for the package CD of each test",
        "Ideally a bridge or VLAN for the test VMs with internet access but no access to your LAN",
    ]
    fields = [
        Field("api_url", "API URL", placeholder="https://pve01.lab.local:8006", required=True, group="Connection"),
        Field("token_id", "API token ID", default="ipr-packager@pve!packager", required=True, group="Connection",
              help="Created by the setup script."),
        Field("token_secret", "API token secret", "password", secret=True, group="Connection",
              help="Printed by the setup script. Save the runner without it first to get the script."),
        Field("tls", "TLS certificate", "select", default="pin", group="Connection",
              options=[["pin", "Pin the certificate on first contact (self-signed)"], ["ca", "Verify against trusted CAs"]]),
        Field("node", "Node", placeholder="pve01", required=True, group="VMs",
              help="The node that holds the templates. The test VMs run there."),
        Field("templates", "Templates (images)", "textarea", required=True, group="VMs",
              placeholder="win11-bare = 9000  Windows 11, nothing extra\nwin11-runtimes = 9001  plus VC++, .NET, WebView2",
              help="One per line: image name = VM ID of a template, then a description. The first one is the default."),
        Field("pool", "Pool", default="intune-packager", group="VMs",
              help="The test VMs are created in this pool. The setup script gives the token rights for it."),
        Field("iso_storage", "ISO storage", default="local", group="VMs",
              help="Storage for the package CD of each test (content type ISO image). Deleted after the test."),
        Field("full_clone", "Full clones", "checkbox", default=False, group="VMs",
              help="Off: linked clones (fast and small; the templates must be templates)."),
        Field("clone_storage", "Storage for full clones", placeholder="local-lvm", group="VMs",
              help="Only for full clones. Empty = the template's storage."),
        Field("bridge", "Network bridge", placeholder="vmbr9", group="VMs",
              help="Optional: put the test VMs on this bridge instead of the template's. Use a network with internet "
                   "access but no access to your LAN."),
        Field("parallel", "Parallel tests", "number", default=2, group="VMs"),
        Field("boot_minutes", "Boot timeout (minutes)", "number", default=10, group="VMs"),
        Field("keep_failed", "Keep the VMs of failed tests", "checkbox", default=False, group="VMs",
              help="For troubleshooting: the stopped clone stays in the pool; delete it yourself afterwards."),
    ]

    # -------------------------------------------------------------- config
    def validate(self, config: dict, secrets: dict) -> list[str]:
        problems = []
        if config.get("api_url") and not str(config["api_url"]).startswith("https://"):
            problems.append("The API URL must start with https://")
        if config.get("token_id") and not TOKEN_ID.match(str(config["token_id"])):
            problems.append("The API token ID looks like user@realm!name")
        try:
            if config.get("templates") and not parse_templates(config["templates"]):
                problems.append("Add at least one template")
        except ValueError as exc:
            problems.append(str(exc))
        for key in ("node", "pool", "iso_storage", "clone_storage", "bridge"):
            if config.get(key) and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", str(config[key])):
                problems.append(f"Invalid value for {key}")
        if not 1 <= int(config.get("parallel") or 1) <= 16:
            problems.append("Parallel tests: 1 to 16")
        return problems

    def slots(self, config: dict) -> int:
        return max(1, min(16, int(config.get("parallel") or 1)))

    def summary(self, config: dict) -> str:
        try:
            names = [t["name"] for t in parse_templates(config.get("templates") or "")]
        except ValueError:
            names = []
        return f"{config.get('api_url')} · node {config.get('node')} · {', '.join(names) or 'no templates'} · {self.slots(config)} parallel"

    def setup_script(self, ctx: RunnerContext) -> str:
        quote_sh = lambda s: str(s or "").replace("'", "'\\''")  # noqa: E731 - inside bash single quotes
        try:
            vmids = " ".join(str(t["vmid"]) for t in parse_templates(ctx.value("templates", "")))
        except ValueError:
            vmids = ""
        script = SETUP_SCRIPT
        for key, value in {
            "@@NAME@@": str(ctx.name).replace("\n", " "), "@@POOL@@": quote_sh(ctx.value("pool", "intune-packager")),
            "@@TEMPLATES@@": vmids, "@@ISO_STORAGE@@": quote_sh(ctx.value("iso_storage", "local")),
            "@@CLONE_STORAGE@@": quote_sh(ctx.value("clone_storage", "") if ctx.value("full_clone") else ""),
            "@@BRIDGE@@": quote_sh(ctx.value("bridge", "")),
        }.items():
            script = script.replace(key, value)
        return script

    # --------------------------------------------------------------- check
    async def check(self, ctx: RunnerContext) -> CheckResult:
        pinned_now = None
        if TRANSPORT is None and ctx.value("tls", "pin") == "pin" and not ctx.host_keys.get("tls"):
            try:
                pem = await asyncio.to_thread(server_certificate, str(ctx.value("api_url")))
            except (OSError, ValueError) as exc:
                return CheckResult(False, f"Proxmox API not reachable: {exc}")
            ctx.pin_host_key("tls", pem)
            pinned_now = ssh.fingerprint(pem)
        try:
            api = Api(ctx)
        except RunnerError as exc:
            return CheckResult(False, str(exc))
        problems: list[str] = []
        warnings: list[str] = []
        images: list[dict] = []
        try:
            version = (await api.call("GET", "/version") or {}).get("version", "?")
            full = bool(ctx.value("full_clone", False))
            for t in parse_templates(ctx.value("templates", "")):
                try:
                    cfg = await api.call("GET", f"{api.vm(t['vmid'])}/config") or {}
                except ApiError as exc:
                    problems.append(f"Template {t['vmid']} ({t['name']}) on node {api.node}: {exc}")
                    continue
                if not full and not cfg.get("template"):
                    problems.append(f"VM {t['vmid']} ({t['name']}) is not a template. Linked clones need one "
                                    "(More > Convert to template), or turn on full clones.")
                agent = str(cfg.get("agent") or "0")
                if not (agent.startswith("1") or "enabled=1" in agent):
                    problems.append(f"VM {t['vmid']} ({t['name']}): the QEMU guest agent option is off (Options > QEMU Guest Agent).")
                if cfg.get("ostype") and not str(cfg["ostype"]).startswith("win"):
                    warnings.append(f"VM {t['vmid']} ({t['name']}) has OS type {cfg['ostype']}, expected Windows.")
                images.append({"name": t["name"], "description": t["description"], "vmid": t["vmid"],
                               "memory_mb": cfg.get("memory"), "cores": cfg.get("cores")})
            storage = ctx.value("iso_storage", "local")
            try:
                st = await api.call("GET", f"/nodes/{api.node}/storage/{storage}/status") or {}
                if "iso" not in str(st.get("content") or ""):
                    problems.append(f"Storage {storage} does not hold ISO images (Datacenter > Storage > Content).")
            except ApiError as exc:
                problems.append(f"ISO storage {storage}: {exc}")
            pool = ctx.value("pool", "intune-packager")
            try:
                members = (await api.call("GET", f"/pools/{pool}") or {}).get("members") or []
                left = [m for m in members if str(m.get("name") or "").startswith("ipr-") and not m.get("template")]
                if left:
                    warnings.append(f"{len(left)} test VM(s) in pool {pool} ("
                                    + ", ".join(f"{m.get('vmid')} {m.get('name')}" for m in left[:5])
                                    + "). Running tests have one each; others are leftovers you can delete.")
            except ApiError as exc:
                warnings.append(f"Pool {pool} is not visible ({exc}). Run the setup script.")
        except RunnerError as exc:
            return CheckResult(False, str(exc))
        finally:
            await api.close()
        message = f"Proxmox VE {version} · node {api.node} · images: {', '.join(i['name'] for i in images) or 'none'}"
        if pinned_now:
            message += f" · certificate pinned ({pinned_now[:30]}…)"
        if problems:
            message, warnings = problems[0], problems[1:] + warnings
        return CheckResult(not problems, message, capabilities={"images": images, "version": version, "node": api.node},
                           warnings=warnings)

    # ---------------------------------------------------------------- test
    async def run_test(self, ctx: RunnerContext, run_id: str, spec: dict, package_zip: Path, out_dir: Path,
                       emit: Emit, live: Live | None = None) -> dict:
        templates = parse_templates(ctx.value("templates", ""))
        image = spec.get("image") or (templates[0]["name"] if templates else None)
        tpl = next((t for t in templates if t["name"] == image), None)
        if not tpl:
            raise RunnerError(f"unknown image {image!r} (configured: {', '.join(t['name'] for t in templates)})")
        api = Api(ctx)
        vmid: int | None = None
        volid: str | None = None
        passed = False
        guest_dir = f"{GUEST_DIR}\\{run_id}"
        harness = f"{guest_dir}\\Invoke-PackageTest.ps1"

        def harness_args(action: str, *extra: str) -> list[str]:
            return [GUEST_PS, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", harness,
                    "-Action", action, "-RunDir", guest_dir, *extra]

        try:
            spec_file = out_dir / "spec.json"
            spec_file.write_text(json.dumps({k: v for k, v in spec.items() if k != "image"}, indent=1), encoding="utf-8")
            iso = out_dir / f"ipr-{run_id}.iso"
            emit("Building the package CD")
            await asyncio.to_thread(build_iso, iso, run_id, {"Invoke-PackageTest.ps1": HARNESS, "spec.json": spec_file,
                                                              "package.zip": package_zip})
            storage = ctx.value("iso_storage", "local")
            emit(f"Uploading the package CD ({iso.stat().st_size / 1024 / 1024:.1f} MB) to {storage}")
            with open(iso, "rb") as fh:
                upid = await api.call("POST", f"/nodes/{api.node}/storage/{storage}/upload", data={"content": "iso"},
                                      files={"filename": (iso.name, fh, "application/octet-stream")}, timeout=3600)
            volid = f"{storage}:iso/{iso.name}"
            await api.wait_task(upid, "Uploading the package CD")
            iso.unlink(missing_ok=True)

            emit(f"Cloning template {tpl['vmid']} ({image})" + (" as a full clone" if ctx.value("full_clone") else ""))
            vmid = await self._clone(api, ctx, tpl["vmid"], vm_name(run_id))
            cfg = await api.call("GET", f"{api.vm(vmid)}/config") or {}
            changes = {self._cd_slot(cfg): f"{volid},media=cdrom", "tags": "intune-packager",
                       "description": f"Intune Packager test {run_id}. Deleted after the test."}
            bridge = ctx.value("bridge")
            if bridge and cfg.get("net0"):
                changes["net0"] = re.sub(r"bridge=[^,]+", f"bridge={bridge}", str(cfg["net0"]))
            await api.call("PUT", f"{api.vm(vmid)}/config", json=changes)
            emit(f"Starting VM {vmid}")
            await api.wait_task(await api.call("POST", f"{api.vm(vmid)}/status/start"), "Starting the VM", 300)

            emit("Waiting for Windows to boot")
            started_at = time.monotonic()
            os_info = await self._wait_for_agent(api, vmid, float(ctx.value("boot_minutes", 10)) * 60)
            guest = " ".join(str(os_info.get(k)) for k in ("pretty-name", "kernel-release") if os_info.get(k))
            emit(f"Windows is up after {int(time.monotonic() - started_at)} s" + (f": {guest}" if guest else ""))

            emit("Copying the package into the VM and starting the test as SYSTEM")
            code, out, err = await api.exec(vmid, _ps_args(BOOTSTRAP.replace("@RUN@", run_id)), 600)
            try:
                started = ssh.last_json(out)
            except RunnerError:
                started = {}
            if not started.get("started"):
                raise RunnerError(f"could not start the test in the VM (exit {code}): "
                                  + ((err or out).strip()[-500:] or "no output"))

            state = await self._poll(api, vmid, spec, harness_args, emit, live)

            shots = []
            png = await self._screenshot(api, vmid, harness_args)
            if png:
                (out_dir / "screenshot-01.png").write_bytes(png)
                shots.append("screenshot-01.png")
            logs = await api.read_binary(vmid, f"{guest_dir}\\logs.zip")
            if logs:
                (out_dir / "logs.zip").write_bytes(logs)
            if shots and logs:
                add_screenshots(out_dir, shots)
            text = await api.read_text(vmid, f"{guest_dir}\\result.json")
            if not text:
                raise RunnerError(f"the test ended ({state}) without a result")
            result = json.loads(text.lstrip("\ufeff"))
            result["vm_image"] = image
            if guest:
                result.setdefault("guest", guest)
            if shots and logs:
                result["screenshots"] = shots
            passed = bool(result.get("passed"))
            return result
        finally:
            await self._cleanup(api, ctx, vmid, volid, passed, emit)
            await api.close()

    # ------------------------------------------------------------- helpers
    @staticmethod
    async def _clone(api: Api, ctx: RunnerContext, template: int, name: str) -> int:
        full = bool(ctx.value("full_clone", False))
        for attempt in range(5):  # parallel tests can race for the same free VM ID
            vmid = int(await api.call("GET", "/cluster/nextid"))
            body = {"newid": vmid, "name": name, "full": 1 if full else 0}
            if ctx.value("pool"):
                body["pool"] = ctx.value("pool")
            if full and ctx.value("clone_storage"):
                body["storage"] = ctx.value("clone_storage")
            try:
                upid = await api.call("POST", f"{api.vm(template)}/clone", json=body)
            except ApiError as exc:
                if "already exists" in str(exc) and attempt < 4:
                    await asyncio.sleep(1 + attempt)
                    continue
                raise
            await api.wait_task(upid, "Cloning the template", 1800)
            return vmid
        raise RunnerError("could not find a free VM ID for the clone")

    @staticmethod
    def _cd_slot(cfg: dict) -> str:
        """A CD drive for the package: an existing empty CD drive or a free IDE/SATA slot."""
        for slot in ("ide2", "ide3", "ide1", "sata4", "sata5"):
            value = str(cfg.get(slot) or "")
            if not value or "media=cdrom" in value:
                return slot
        raise RunnerError("the template has no free IDE/SATA slot for the package CD")

    @staticmethod
    async def _wait_for_agent(api: Api, vmid: int, timeout: float) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                await api.call("POST", f"{api.vm(vmid)}/agent/ping", timeout=20)
            except ApiError as exc:
                if exc.status in (401, 403):
                    raise
                await asyncio.sleep(3 if TRANSPORT is None else 0.05)
                continue
            try:
                data = await api.call("GET", f"{api.vm(vmid)}/agent/get-osinfo") or {}
                return data.get("result", data) or {}
            except RunnerError:
                return {}
        raise RunnerError(f"Windows did not answer within {int(timeout // 60)} minutes (QEMU guest agent missing or "
                          "not running in the template, or Windows is stuck while booting: look at the VM console)")

    async def _poll(self, api: Api, vmid: int, spec: dict, harness_args, emit: Emit, live: Live | None) -> str:
        limit = 60 * (int(spec.get("max_install_minutes") or 60) * 2 + 15 + RESTART_MINUTES * MAX_RESTARTS)
        deadline = time.monotonic() + limit
        offset, state = 0, "running"
        silent_since: float | None = None
        while True:
            await asyncio.sleep(POLL_SECONDS)
            if time.monotonic() > deadline:
                try:
                    await api.exec(vmid, harness_args("abort"), 60)
                except RunnerError:
                    pass
                raise RunnerError(f"the test did not finish within {limit // 60} minutes and was aborted")
            try:
                code, out, _err = await api.exec(vmid, harness_args("status", "-Offset", str(offset)), 120)
                status = ssh.last_json(out)
            except RunnerError as exc:
                if isinstance(exc, ApiError) and exc.status in (401, 403):
                    raise
                if silent_since is None:  # Windows restarts during some tests: say it once
                    silent_since = time.monotonic()
                    emit(f"Windows does not answer ({exc}), probably restarting; waiting")
                continue
            if silent_since is not None:
                emit(f"Windows answers again after {int(time.monotonic() - silent_since)} s")
                silent_since = None
            for line in status.get("progress") or []:
                emit(str(line)[:300])
            offset = int(status.get("next") or offset)
            state = status.get("state") or "unknown"
            if state in ("done", "failed", "aborted"):
                return state
            if live and live.wanted() and state == "running":
                live.tried()
                png = await self._screenshot(api, vmid, harness_args)
                if png:
                    live.put(png)

    @staticmethod
    async def _screenshot(api: Api, vmid: int, harness_args) -> bytes | None:
        """The logged-on user's desktop (Proxmox has no screenshot API; the harness takes it in the user's session)."""
        try:
            code, out, _err = await api.exec(vmid, harness_args("screenshot", "-Inline"), 90)
            info = ssh.last_json(out) if code == 0 else {}
            return base64.b64decode(info["png_base64"]) if info.get("ok") and info.get("png_base64") else None
        except (RunnerError, ValueError, KeyError):
            return None

    @staticmethod
    async def _cleanup(api: Api, ctx: RunnerContext, vmid: int | None, volid: str | None, passed: bool, emit: Emit) -> None:
        keep = vmid is not None and not passed and bool(ctx.value("keep_failed", False))
        if vmid is not None:
            try:
                await api.wait_task(await api.call("POST", f"{api.vm(vmid)}/status/stop"), "Stopping the VM", 300)
            except RunnerError as exc:
                if "not running" not in str(exc):
                    emit(f"Could not stop VM {vmid}: {exc}")
            try:
                if keep:
                    if volid:  # detach the CD, so the ISO can be deleted
                        cfg = await api.call("GET", f"{api.vm(vmid)}/config") or {}
                        slot = next((k for k, v in cfg.items() if isinstance(v, str) and v.startswith(volid)), None)
                        if slot:
                            await api.call("PUT", f"{api.vm(vmid)}/config", json={slot: "none,media=cdrom"})
                    emit(f"Kept VM {vmid} for troubleshooting (stopped, pool {ctx.value('pool')}): delete it in Proxmox when done")
                else:
                    await api.wait_task(await api.call("DELETE", f"{api.vm(vmid)}",
                                                       params={"purge": 1, "destroy-unreferenced-disks": 1}),
                                        "Deleting the test VM", 600)
            except RunnerError as exc:
                emit(f"Could not delete test VM {vmid}: {exc}. Delete it in Proxmox (pool {ctx.value('pool')}).")
        if volid:
            try:
                await api.wait_task(await api.call("DELETE", f"/nodes/{api.node}/storage/{volid.split(':')[0]}/content/"
                                                   + quote(volid, safe="")), "Deleting the package CD", 300)
            except RunnerError as exc:
                emit(f"Could not delete the package CD {volid}: {exc}")
