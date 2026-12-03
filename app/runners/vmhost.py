"""Runner type "Linux VM host": a Debian/Ubuntu machine with QEMU/KVM that starts a fresh Windows VM per test.

The packager talks to the host over SSH. The runner's key is restricted to the helper ``ip-vmhost`` (forced command),
which creates a copy-on-write overlay of a golden image, attaches the package as a CD, boots the VM, runs the same
harness as the Windows machine runner through the QEMU guest agent (as SYSTEM) and deletes the overlay afterwards.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import shlex
import time
from pathlib import Path

import asyncssh

from . import ssh
from .base import CheckResult, Emit, Field, Live, RunnerContext, RunnerError, RunnerPlugin, add_screenshots

HERE = Path(__file__).parent
HELPER = HERE / "vmhost" / "ip-vmhost"
SETUP = HERE / "vmhost" / "setup.sh"
HARNESS = HERE / "harness" / "Invoke-PackageTest.ps1"
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,39}$")
POLL_SECONDS = 5
BUSY_WAIT_MINUTES = 30
IMAGE_MAX_AGE_DAYS = 60


def helper_version() -> str:
    m = re.search(r'^VERSION = "([^"]+)"', HELPER.read_text(encoding="utf-8"), re.M)
    return m.group(1) if m else "?"


class VmHostRunner(RunnerPlugin):
    type_id = "vmhost"
    label = "Linux VM host"
    description = ("A Debian or Ubuntu machine with KVM. Every test runs in a fresh Windows VM that is thrown away "
                   "afterwards, so no reset is needed and several tests can run at once.")
    icon = "server"
    setup_info = {
        "intro": "Run the setup script once as root on the Linux host (sudo bash setup.sh). It installs QEMU/KVM, "
                 "creates the user {user}, installs the ip-vmhost helper, allows this runner's key for that helper "
                 "only and creates an isolated VM network. Read it before you run it. Then build or import a "
                 "Windows image (see docs/test-runners.md).",
        "label": "Setup script (bash, run as root)", "ext": "sh",
    }
    requirements = [
        "Debian 12/13 or Ubuntu 22.04+, x86_64, with VT-x/AMD-V (nested virtualisation if the host is a VM)",
        "About 4-8 GB RAM and 2 vCPUs per parallel test, SSD with 60 GB+ per image",
        "SSH reachable from the packager; the setup script restricts the key to the ip-vmhost helper",
        "A Windows image with the QEMU guest agent: build it with vmhost/packer (Windows ISO needed)",
        "Internet access for the VMs (they are isolated from your LAN and the host)",
        "User-context tests install as the image's autologon user (the Packer images have a standard user for that)",
    ]
    fields = [
        Field("host", "Host", placeholder="kvm01.lab.local", required=True, group="Connection"),
        Field("port", "SSH port", "number", default=22, group="Connection"),
        Field("username", "User", default="ipr-vmhost", required=True, group="Connection",
              help="Created by the setup script."),
        Field("image", "Default image", default="win11-bare", required=True, group="VMs",
              help="Image used when the user does not pick one. 'Test connection' lists the images on the host."),
        Field("parallel", "Parallel tests", "number", default=1, group="VMs",
              help="Tests running at the same time on this host. Each VM needs the image's RAM (usually 4 GB)."),
        Field("vm_network", "VM network", default="10.251.0.0/24", group="VMs",
              help="Private /24 for the test VMs, must not be used in your LAN. Only used by the setup script."),
    ]

    def validate(self, config: dict, secrets: dict) -> list[str]:
        problems = []
        if config.get("image") and not IMAGE_RE.match(str(config["image"])):
            problems.append("Default image: lower case letters, digits, '.', '_' and '-' only")
        if not 1 <= int(config.get("parallel") or 1) <= 16:
            problems.append("Parallel tests must be between 1 and 16")
        try:
            net = ipaddress.ip_network(str(config.get("vm_network") or "10.251.0.0/24"), strict=True)
            if net.version != 4 or net.prefixlen != 24 or not net.is_private:
                raise ValueError
        except ValueError:
            problems.append("VM network must be a private IPv4 /24, e.g. 10.251.0.0/24")
        return problems

    def slots(self, config: dict) -> int:
        return max(1, int(config.get("parallel") or 1))

    def summary(self, config: dict) -> str:
        port = int(config.get("port") or 22)
        return (f"ssh {config.get('username')}@{config.get('host')}" + (f":{port}" if port != 22 else "")
                + f" · image {config.get('image')} · {self.slots(config)} parallel")

    def setup_script(self, ctx: RunnerContext) -> str:
        net = ipaddress.ip_network(str(ctx.value("vm_network", "10.251.0.0/24")))
        quote = lambda s: str(s or "").replace("'", "'\\''")  # noqa: E731 - inside bash single quotes
        helper = HELPER.read_text(encoding="utf-8")
        if "\nIP_VMHOST_EOF\n" in helper:
            raise RunnerError("helper contains the heredoc delimiter")
        script = SETUP.read_text(encoding="utf-8")
        for key, value in {
            "@@NAME@@": str(ctx.name).replace("\n", " "), "@@USER@@": quote(ctx.value("username", "ipr-vmhost")),
            "@@PUBLIC_KEY@@": quote(ctx.public_key), "@@NET@@": str(net.network_address).rsplit(".", 1)[0],
            "@@PARALLEL@@": str(self.slots(ctx.config)),
        }.items():
            script = script.replace(key, value)
        return script.replace("@@HELPER@@", helper.rstrip("\n"))

    # ------------------------------------------------------------- helpers
    def _target(self, ctx: RunnerContext) -> tuple[str, int, str, str]:
        host, port = ctx.value("host"), int(ctx.value("port", 22))
        return host, port, ctx.value("username", "ipr-vmhost"), f"{host}:{port}"

    async def _connect(self, ctx: RunnerContext) -> asyncssh.SSHClientConnection:
        host, port, user, pin = self._target(ctx)
        return await ssh.connect(ctx, host, port, user, pin)

    @staticmethod
    async def _call(conn, *args: str, stdin: Path | None = None, timeout: int = 120) -> dict:
        command = "ip-vmhost " + shlex.join(args)
        try:
            res = await conn.run(command, check=False, timeout=timeout, encoding=None,
                                 stdin=str(stdin) if stdin else asyncssh.DEVNULL)
        except asyncssh.TimeoutError as exc:
            raise RunnerError(f"'{args[0]}' on the VM host timed out after {timeout} s") from exc
        except (OSError, asyncssh.Error) as exc:
            raise RunnerError(f"SSH command failed: {exc}") from exc
        text = (res.stdout or b"").decode("utf-8", "replace") + "\n" + (res.stderr or b"").decode("utf-8", "replace")
        try:
            data = ssh.last_json(text)
        except RunnerError:
            if "command not found" in text or "No such file" in text:
                raise RunnerError("ip-vmhost is not installed on the host. Run the setup script.") from None
            raise
        if data.get("error"):
            err = RunnerError(str(data["error"]))
            err.busy = bool(data.get("busy"))  # type: ignore[attr-defined]
            raise err
        return data

    @staticmethod
    async def _download(conn, run_id: str, name: str, target: Path) -> bool:
        try:
            res = await conn.run(f"ip-vmhost download {shlex.quote(run_id)} {shlex.quote(name)}", check=False,
                                 timeout=600, encoding=None, stdin=asyncssh.DEVNULL, stdout=str(target),
                                 stderr=asyncssh.PIPE)
        except (OSError, asyncssh.Error):
            target.unlink(missing_ok=True)
            return False
        if res.exit_status != 0:
            target.unlink(missing_ok=True)
            return False
        return True

    # --------------------------------------------------------------- check
    async def check(self, ctx: RunnerContext) -> CheckResult:
        try:
            conn = await self._connect(ctx)
        except RunnerError as exc:
            return CheckResult(False, str(exc))
        async with conn:
            try:
                info = await self._call(conn, "info", timeout=60)
            except RunnerError as exc:
                return CheckResult(False, f"Connected, but ip-vmhost failed: {exc}")
        problems = list(info.get("problems") or [])
        warnings = list(info.get("warnings") or [])
        images = info.get("images") or []
        names = [i.get("name") for i in images]
        image = ctx.value("image", "win11-bare")
        if names and image not in names:
            problems.append(f"The default image '{image}' is not on the host (available: {', '.join(names)}).")
        elif not names:
            problems.append("No Windows image on the host yet. Build one with vmhost/packer/build.sh.")
        if info.get("version") != helper_version():
            warnings.append(f"The host runs ip-vmhost {info.get('version')}, this packager ships {helper_version()}. "
                            "Run the setup script again to update it.")
        need = max((int(i.get("memory_mb") or 4096) for i in images), default=4096) * self.slots(ctx.config)
        if info.get("memory_mb") and need + 1024 > int(info["memory_mb"]):
            warnings.append(f"{self.slots(ctx.config)} parallel test(s) need about {need // 1024} GB RAM, "
                            f"the host has {int(info['memory_mb']) // 1024} GB.")
        if int(info.get("max_parallel") or 1) < self.slots(ctx.config):
            warnings.append(f"The host allows only {info.get('max_parallel')} parallel test(s). "
                            "Run the setup script again after changing 'Parallel tests'.")
        for i in images:
            try:
                created = time.mktime(time.strptime(str(i.get("created"))[:10], "%Y-%m-%d"))
            except ValueError:
                continue
            age = (time.time() - created) / 86400
            if age > IMAGE_MAX_AGE_DAYS:
                warnings.append(f"Image {i.get('name')} is {int(age)} days old: rebuild it for current updates "
                                "(evaluation media also expire after 90 days).")
        mem = f"{round(int(info.get('memory_mb') or 0) / 1024)} GB RAM"
        message = f"{info.get('os')} · {info.get('cpus')} CPUs · {mem} · images: {', '.join(names) or 'none'}"
        if problems:
            message = problems[0]
            warnings = problems[1:] + warnings
        return CheckResult(not problems, message, capabilities=info, warnings=warnings)

    # ---------------------------------------------------------------- test
    async def run_test(self, ctx: RunnerContext, run_id: str, spec: dict, package_zip: Path, out_dir: Path,
                       emit: Emit, live: Live | None = None) -> dict:
        image = spec.get("image") or ctx.value("image", "win11-bare")
        if not IMAGE_RE.match(str(image)):
            raise RunnerError(f"invalid image name {image!r}")
        emit(f"Connecting to the VM host {ctx.value('host')}")
        conn = await self._connect(ctx)
        try:
            spec_file = out_dir / "spec.json"
            spec_file.write_text(json.dumps({k: v for k, v in spec.items() if k != "image"}, indent=1), encoding="utf-8")
            emit(f"Uploading package ({package_zip.stat().st_size / 1024 / 1024:.1f} MB)")
            for local, name in ((HARNESS, "Invoke-PackageTest.ps1"), (spec_file, "spec.json"), (package_zip, "package.zip")):
                await self._call(conn, "upload", run_id, name, str(local.stat().st_size), stdin=local, timeout=3600)

            waited_since = None
            while True:
                try:
                    await self._call(conn, "start", run_id, image)
                    break
                except RunnerError as exc:
                    if not getattr(exc, "busy", False):
                        raise
                    if waited_since is None:
                        waited_since = time.monotonic()
                        emit(f"VM host busy ({exc}), waiting")
                    if time.monotonic() - waited_since > BUSY_WAIT_MINUTES * 60:
                        raise RunnerError(f"The VM host stayed busy for {BUSY_WAIT_MINUTES} minutes: {exc}") from None
                    await asyncio.sleep(30)

            limit = 60 * (int(spec.get("max_install_minutes") or 60) * 2 + 75)  # + boot, copy, restarts, logs
            deadline = time.monotonic() + limit
            offset, status = 0, {}
            while time.monotonic() < deadline:
                await asyncio.sleep(POLL_SECONDS)
                try:
                    status = await self._call(conn, "status", run_id, str(offset), timeout=60)
                except RunnerError as exc:
                    if "SSH command failed" not in str(exc) and "timed out" not in str(exc):
                        raise
                    conn.close()  # connection dropped: the test keeps running on the host
                    emit("Connection to the VM host lost, reconnecting")
                    conn = await self._connect(ctx)
                    continue
                for line in status.get("progress") or []:
                    emit(str(line)[:300])
                offset = int(status.get("next") or offset)
                if status.get("state") not in ("queued", "running"):
                    break
                if live and status.get("screen") and live.wanted():  # "screen": the VM has started
                    await self._live_screenshot(conn, run_id, live)
            else:
                await self._call(conn, "abort", run_id)
                raise RunnerError(f"the test did not finish within {limit // 60} minutes and was aborted")

            files = status.get("files") or []
            shots = []
            for name in files:
                if name.startswith("screenshot-") and await self._download(conn, run_id, name, out_dir / name):
                    shots.append(name)
            if "logs.zip" in files:
                await self._download(conn, run_id, "logs.zip", out_dir / "logs.zip")
            if shots:
                self._add_screenshots(out_dir, shots)
            if status.get("state") != "done" or "result.json" not in files:
                raise RunnerError(status.get("error") or f"the test ended ({status.get('state')}) without a result")
            if not await self._download(conn, run_id, "result.json", out_dir / "result.json"):
                raise RunnerError("could not download the result from the VM host")
            result = json.loads((out_dir / "result.json").read_text(encoding="utf-8-sig"))
            result["vm_image"] = image
            if status.get("guest"):
                result.setdefault("guest", status["guest"])
            if shots:
                result["screenshots"] = shots
            return result
        finally:
            try:
                await self._call(conn, "cleanup", run_id, timeout=120)
            except RunnerError:
                pass
            conn.close()

    _add_screenshots = staticmethod(add_screenshots)

    @staticmethod
    async def _live_screenshot(conn, run_id: str, live: Live) -> None:
        """The VM console right now (QMP screendump on the host), for the live view."""
        live.tried()
        try:
            res = await conn.run(f"ip-vmhost screen {shlex.quote(run_id)}", check=False, timeout=60, encoding=None,
                                 stdin=asyncssh.DEVNULL)
        except (OSError, asyncssh.Error):
            return
        if res.exit_status == 0 and res.stdout:
            live.put(bytes(res.stdout))
