"""Runner type "Windows machine": a Windows PC or VM the admin provides, reached over OpenSSH."""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

from . import reset, ssh
from .base import CheckResult, Emit, Field, Live, RunnerContext, RunnerError, RunnerPlugin

HARNESS = Path(__file__).parent / "harness" / "Invoke-PackageTest.ps1"
BASE_DIR = r"C:\ProgramData\IntunePackagerRunner"
POLL_SECONDS = 5

RESTART_MINUTES = 15  # how long a restart during a test may take until SSH answers again
MAX_RESTARTS = 3      # the harness restarts Windows at most this often per test

INFO_SCRIPT = r"""
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
$arch = $env:PROCESSOR_ARCHITEW6432; if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
$enrolled = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue |
  Where-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ProviderID -eq 'MS DM Server' }).Count -gt 0
$console = $cs.UserName
$reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
  (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
[pscustomobject]@{
  os = $os.Caption; version = $os.Version; display_version = $cv.DisplayVersion; build = "$($cv.CurrentBuild).$($cv.UBR)"
  architecture = $arch; computer = $env:COMPUTERNAME; user = $id.Name; is_admin = $admin
  free_disk_gb = [math]::Round($disk.FreeSpace / 1GB, 1); memory_gb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
  powershell = $PSVersionTable.PSVersion.ToString(); mdm_enrolled = $enrolled; reboot_pending = $reboot
  logged_on_user = $console
} | ConvertTo-Json -Compress
"""

SETUP_SCRIPT = r"""# Intune Packager test runner setup for "{name}"
# Run once on the test machine in an elevated Windows PowerShell (Run as administrator).
# It installs the OpenSSH server, creates a local admin account for the runner (key login only)
# and allows SSH through the firewall. Review it before running.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

$RunnerUser = '{user}'
$PublicKey  = '{public_key}'
$AllowFrom  = '{allow_from}'   # address(es) of the packager, e.g. 10.0.10.5 or 10.0.10.0/24; Any = everyone

# 1. OpenSSH server
$cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' | Select-Object -First 1
if ($cap.State -ne 'Installed') {{ Add-WindowsCapability -Online -Name $cap.Name | Out-Null }}
Set-Service -Name sshd -StartupType Automatic
Start-Service sshd

# 2. Local admin account for the runner. The random password is never shown: login is by key only.
if (-not (Get-LocalUser -Name $RunnerUser -ErrorAction SilentlyContinue)) {{
    Add-Type -AssemblyName System.Web
    $pw = ConvertTo-SecureString ([System.Web.Security.Membership]::GeneratePassword(32, 6)) -AsPlainText -Force
    New-LocalUser -Name $RunnerUser -Password $pw -PasswordNeverExpires -AccountNeverExpires `
        -Description 'Intune Packager test runner' | Out-Null
}}
# Administrators group by SID, so it also works on non-English Windows
$admins = Get-LocalGroup -SID 'S-1-5-32-544'
if (-not (Get-LocalGroupMember -Group $admins -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -like "*\$RunnerUser" }})) {{
    Add-LocalGroupMember -Group $admins -Member $RunnerUser
}}

# 3. Public key. For admin accounts, Windows OpenSSH only reads administrators_authorized_keys.
$keyFile = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
if (-not (Test-Path $keyFile) -or -not (Select-String -Path $keyFile -SimpleMatch $PublicKey -Quiet)) {{
    Add-Content -Path $keyFile -Value $PublicKey -Encoding ascii
}}
icacls.exe $keyFile /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null

# 4. Working folder for test runs
$work = Join-Path $env:ProgramData 'IntunePackagerRunner'
New-Item -ItemType Directory -Force -Path $work | Out-Null

# 5. Firewall: SSH only from the packager
Get-NetFirewallRule -Name 'IntunePackager-SSH' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -Name 'IntunePackager-SSH' -DisplayName 'Intune Packager test runner (SSH)' -Direction Inbound `
    -Protocol TCP -LocalPort 22 -RemoteAddress $AllowFrom -Action Allow | Out-Null

Write-Host "Done. Fingerprint of this machine's SSH host key:"
Get-ChildItem "$env:ProgramData\ssh\ssh_host_*_key.pub" | ForEach-Object {{ ssh-keygen.exe -lf $_.FullName }}
Write-Host "Back in the packager: 'Test connection'. If this is a VM, take the clean snapshot now."
"""


class WindowsMachineRunner(RunnerPlugin):
    type_id = "windows"
    label = "Windows machine"
    description = "A Windows PC or VM you provide. The packager connects over SSH and runs each test directly on it."
    icon = "windows"
    setup_info = {
        "intro": "Run the setup script once on the test machine in an elevated Windows PowerShell. It installs the "
                 "OpenSSH server, creates the account {user}, adds this runner's public key and opens port 22. "
                 "Read it before you run it.",
        "label": "Setup script (PowerShell, run as administrator)", "ext": "ps1",
    }
    requirements = [
        "Windows 10 22H2 or Windows 11, x64",
        "OpenSSH Server, TCP 22 reachable from the packager",
        "A local admin account with this runner's public key (the setup script does both)",
        "Internet access, some installers download components",
        "Not enrolled in Intune and no real data on it: installers run as SYSTEM",
        "Recommended: a VM with a clean snapshot and a reset (Proxmox, Hyper-V, VMware)",
        "For apps with install behavior User: a logged-on standard user (autologon), the test installs as that user",
        "The machine may be restarted during a test when a package asks for it",
        "RDP is not needed. Use it only if you want to watch.",
    ]
    fields = [
        Field("host", "Host", placeholder="pkg-test-01.lab.local", required=True, group="Connection"),
        Field("port", "SSH port", "number", default=22, group="Connection"),
        Field("username", "User", default="ipr-runner", required=True, group="Connection"),
        Field("password", "Password", "password", secret=True, group="Connection",
              help="Only if you cannot use the generated key. Key login is recommended."),
        Field("allow_from", "Packager address (for the firewall rule)", placeholder="10.0.10.5", group="Connection",
              help="Used in the setup script. Empty = Any."),
        *reset.RESET_FIELDS,
    ]

    def summary(self, config: dict) -> str:
        return f"ssh {config.get('username')}@{config.get('host')}" + (
            f":{config.get('port')}" if int(config.get("port") or 22) != 22 else "")

    def setup_script(self, ctx: RunnerContext) -> str:
        quote = lambda s: str(s or "").replace("'", "''")  # noqa: E731 - PowerShell single-quote escaping
        return SETUP_SCRIPT.format(name=quote(ctx.name), user=quote(ctx.value("username", "ipr-runner")),
                                   public_key=quote(ctx.public_key), allow_from=quote(ctx.value("allow_from") or "Any"))

    # ------------------------------------------------------------- connect
    def _target(self, ctx: RunnerContext) -> tuple[str, int, str, str]:
        host, port = ctx.value("host"), int(ctx.value("port", 22))
        return host, port, ctx.value("username", "ipr-runner"), f"{host}:{port}"

    async def _connect(self, ctx: RunnerContext, wait: int = 0):
        host, port, user, pin = self._target(ctx)
        if wait:
            return await ssh.wait_for_ssh(ctx, host, port, user, pin, ctx.value("password"), wait)
        return await ssh.connect(ctx, host, port, user, pin, ctx.value("password"))

    async def check(self, ctx: RunnerContext) -> CheckResult:
        try:
            conn = await self._connect(ctx)
        except RunnerError as exc:
            return CheckResult(False, str(exc))
        async with conn:
            code, out, err = await ssh.run(conn, ssh.powershell(INFO_SCRIPT), timeout=90)
        try:
            info = ssh.last_json(out)
        except RunnerError as exc:
            if code != 0:
                return CheckResult(False, f"Connected, but PowerShell failed (exit {code}): "
                                          f"{(err or out).strip()[-300:] or 'no output'}")
            return CheckResult(False, f"Connected, but this does not look like Windows: {exc}")
        warnings = []
        if not info.get("is_admin"):
            warnings.append(f"{info.get('user')} is not an administrator; tests cannot run as SYSTEM.")
        if info.get("mdm_enrolled"):
            warnings.append("The machine is enrolled in an MDM (Intune). Its policies and apps can change test results.")
        if info.get("reboot_pending"):
            warnings.append("A reboot is pending on the machine.")
        if (info.get("free_disk_gb") or 0) < 10:
            warnings.append(f"Only {info.get('free_disk_gb')} GB free on C:.")
        if not info.get("logged_on_user"):
            warnings.append("No user is logged on: apps with install behavior User cannot be tested (set up autologon of a "
                            "standard user to test them).")
        if ctx.value("reset_mode", "none") == "none":
            warnings.append("No reset configured: leftovers of earlier tests can hide problems.")
        version = " ".join(str(x) for x in (info.get("os"), info.get("display_version")) if x)
        return CheckResult(info.get("is_admin", False), f"{version} · build {info.get('build')} · {info.get('architecture')}",
                           capabilities=info, warnings=warnings)

    @staticmethod
    async def _live_screenshot(conn, command: str, out_dir: Path, live: Live) -> None:
        """Desktop of the logged-on user (needs one: autologon), for the live view."""
        live.tried()
        try:
            code, out, _err = await ssh.run(conn, command, timeout=60)
            info = ssh.last_json(out) if code == 0 else {}
            target = out_dir / "live.png"
            if info.get("ok") and await ssh.get(conn, str(info["file"]), target):
                live.put(target.read_bytes())
                target.unlink(missing_ok=True)
        except RunnerError:
            pass  # the live view is best effort

    # ----------------------------------------------------------------- test
    async def run_test(self, ctx: RunnerContext, run_id: str, spec: dict, package_zip: Path, out_dir: Path,
                       emit: Emit, live: Live | None = None) -> dict:
        did_reset = await reset.reset(ctx, emit)
        emit("Connecting to the test machine")
        conn = await self._connect(ctx, wait=600 if did_reset else 0)
        run_dir = f"{BASE_DIR}\\{run_id}"
        harness = f"{run_dir}\\Invoke-PackageTest.ps1"

        def harness_cmd(action: str, extra: str = "") -> str:
            return (f'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{harness}" '
                    f'-Action {action} -RunDir "{run_dir}" {extra}').strip()

        try:
            # judged by whether the folder exists afterwards, not by the exit code alone (see ssh.PS_PREAMBLE)
            code, out, err = await ssh.run(conn, ssh.powershell(
                f"New-Item -ItemType Directory -Force -Path '{run_dir}' | Out-Null\n"
                f"[pscustomobject]@{{ok = (Test-Path -LiteralPath '{run_dir}' -PathType Container)}} | ConvertTo-Json -Compress"),
                timeout=60)
            try:
                made = bool(ssh.last_json(out).get("ok"))
            except RunnerError:
                made = False
            if not made:
                raise RunnerError(f"cannot create {run_dir} (exit {code}): {(err or out).strip()[-400:] or 'no output'}")
            spec_file = out_dir / "spec.json"
            spec_file.write_text(json.dumps(spec, indent=1), encoding="utf-8")
            emit(f"Uploading package ({package_zip.stat().st_size / 1024 / 1024:.1f} MB)")
            await ssh.put(conn, HARNESS, harness)
            await ssh.put(conn, spec_file, f"{run_dir}\\spec.json")
            await ssh.put(conn, package_zip, f"{run_dir}\\package.zip")

            code, out, err = await ssh.run(conn, harness_cmd("start"), timeout=120)
            try:
                started = ssh.last_json(out)
            except RunnerError:
                started = {}
            if not started.get("started"):
                raise RunnerError(f"could not start the test (exit {code}): {(err or out).strip()[-400:] or 'no output'}")

            limit = 60 * (int(spec.get("max_install_minutes") or 60) * 2 + 15 + RESTART_MINUTES * MAX_RESTARTS)
            deadline = time.monotonic() + limit
            offset, state = 0, "running"
            while time.monotonic() < deadline:
                await asyncio.sleep(POLL_SECONDS)
                try:
                    code, out, err = await ssh.run(conn, harness_cmd("status", f"-Offset {offset}"), timeout=60)
                    status = ssh.last_json(out)
                except RunnerError:
                    # connection dropped, usually because Windows restarts during the test: wait for SSH again
                    conn.close()
                    emit("Connection lost, waiting for the machine (it may be restarting)")
                    conn = await self._connect(ctx, wait=60 * RESTART_MINUTES)
                    emit("Connected again")
                    continue
                for line in status.get("progress") or []:
                    emit(str(line)[:300])
                offset = int(status.get("next") or offset)
                state = status.get("state") or "unknown"
                if state in ("done", "failed", "aborted"):
                    break
                if live and live.wanted() and state == "running":
                    await self._live_screenshot(conn, harness_cmd("screenshot"), out_dir, live)
            else:
                await ssh.run(conn, harness_cmd("abort"), timeout=60)
                raise RunnerError(f"the test did not finish within {limit // 60} minutes and was aborted")

            result_file = out_dir / "result.json"
            if not await ssh.get(conn, f"{run_dir}\\result.json", result_file):
                raise RunnerError(f"the test ended ({state}) without a result")
            await ssh.get(conn, f"{run_dir}\\logs.zip", out_dir / "logs.zip")
            return json.loads(result_file.read_text(encoding="utf-8-sig"))
        finally:
            try:
                await ssh.run(conn, harness_cmd("cleanup"), timeout=120)
            except RunnerError:
                pass
            conn.close()
