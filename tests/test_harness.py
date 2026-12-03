"""Checks of the PowerShell test harness. Needs pwsh (PowerShell 7) and is skipped without it.

The Windows-only parts (scheduled tasks, MSI COM, registry views, 32-bit cmd) can only be tested on a
real Windows runner; here the functions are loaded from the script's syntax tree and the portable logic
(version and value comparison, return codes, file rules, detection aggregation) is exercised.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

HARNESS = Path(__file__).parent.parent / "app" / "runners" / "harness" / "Invoke-PackageTest.ps1"
PWSH = shutil.which("pwsh")
pytestmark = pytest.mark.skipif(not PWSH, reason="pwsh not installed")

LOADER = r"""
$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile('{harness}', [ref]$tokens, [ref]$errors)
if ($errors) {{ throw "parse errors: $errors" }}
$ast.FindAll({{ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }}, $true) |
    ForEach-Object {{ . ([scriptblock]::Create($_.Extent.Text)) }}
$RunDir = '{run_dir}'
$Utf8 = New-Object System.Text.UTF8Encoding $false
"""


def pwsh(tmp_path: Path, body: str):
    script = LOADER.format(harness=str(HARNESS).replace("'", "''"), run_dir=str(tmp_path)) + body
    out = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_harness_parses():
    out = subprocess.run([PWSH, "-NoProfile", "-Command",
                          f"$t=$null;$e=$null;[System.Management.Automation.Language.Parser]::ParseFile('{HARNESS}',[ref]$t,[ref]$e)|Out-Null;$e.Count"],
                         capture_output=True, text=True, timeout=60)
    assert out.stdout.strip() == "0", out.stdout + out.stderr


def test_version_and_value_comparison(tmp_path: Path):
    r = pwsh(tmp_path, r"""
@{
  pad = (Compare-Values (ConvertTo-Version '5.2') 'equals' (ConvertTo-Version '5.2.0.0'))
  ge = (Compare-Values (ConvertTo-Version '10.0.19045.1') 'greaterThanOrEqual' (ConvertTo-Version '10.0.19045'))
  lt = (Compare-Values (ConvertTo-Version '1.9') 'lessThan' (ConvertTo-Version '1.10'))
  str = (Compare-Values 'Enabled' 'equals' 'enabled')
  num = (Compare-Values ([double]3) 'greaterThan' 2)
  nullv = (Compare-Values $null 'equals' 'x')
  garbage = ($null -eq (ConvertTo-Version 'abc'))
} | ConvertTo-Json -Compress
""")
    assert r == {"pad": True, "ge": True, "lt": True, "str": True, "num": True, "nullv": False, "garbage": True}


def test_return_code_mapping(tmp_path: Path):
    r = pwsh(tmp_path, r"""
$custom = @([pscustomobject]@{ code = 0; type = 'success' }, [pscustomobject]@{ code = 42; type = 'success' })
@{
  d0 = (Get-CodeType 0 $null); d3010 = (Get-CodeType 3010 $null); d1618 = (Get-CodeType 1618 $null); d5 = (Get-CodeType 5 $null)
  c42 = (Get-CodeType 42 $custom); c3010 = (Get-CodeType 3010 $custom); t = (Get-CodeType $null $null)
  ok = (Test-Ok 'softReboot'); notok = (Test-Ok 'retry')
} | ConvertTo-Json -Compress
""")
    assert r == {"d0": "success", "d3010": "softReboot", "d1618": "retry", "d5": "failed", "c42": "success",
                 "c3010": "failed", "t": "timeout", "ok": True, "notok": False}


def test_file_rules_and_detection_aggregation(tmp_path: Path):
    app = tmp_path / "Acme"
    app.mkdir()
    (app / "viewer.exe").write_bytes(b"x" * 2048)
    rules = [
        {"type": "file", "path": str(app), "file_or_folder": "viewer.exe", "file_method": "exists"},
        {"type": "file", "path": str(app), "file_or_folder": "viewer.exe", "file_method": "sizeInMB", "operator": "lessThan", "value": "1"},
        {"type": "file", "path": str(app), "file_or_folder": "old.exe", "file_method": "doesNotExist"},
    ]
    missing = [{"type": "file", "path": str(app), "file_or_folder": "nope.exe", "file_method": "exists"}]
    (tmp_path / "rules.json").write_text(json.dumps({"ok": rules, "missing": missing}))
    r = pwsh(tmp_path, r"""
$rules = Get-Content (Join-Path $RunDir 'rules.json') -Raw | ConvertFrom-Json
@{ ok = (Test-Detection $rules.ok); missing = (Test-Detection $rules.missing); none = (Test-Detection $null) } | ConvertTo-Json -Depth 6 -Compress
""")
    assert r["ok"]["detected"] is True and [x["detected"] for x in r["ok"]["rules"]] == [True, True, True]
    assert r["missing"]["detected"] is False
    assert r["missing"]["rules"][0]["detail"].endswith("exists: False")
    assert r["none"]["detected"] is False and r["none"]["rules"] == []


def test_32bit_path_expansion(tmp_path: Path):
    r = pwsh(tmp_path, r"""
$env:ProgramFiles = 'C:\Program Files'; ${env:ProgramFiles(x86)} = 'C:\Program Files (x86)'
@{ wow = (Expand-DetectionPath '%ProgramFiles%\Acme' $true); native = (Expand-DetectionPath '%ProgramFiles%\Acme' $false) } | ConvertTo-Json -Compress
""")
    assert r == {"wow": "C:\\Program Files (x86)\\Acme", "native": "C:\\Program Files\\Acme"}


def test_loader_error_codes(tmp_path: Path):
    r = pwsh(tmp_path, r"""
@{
  dll = (Get-LoaderError -1073741515)
  dll_unsigned = (Get-LoaderError 3221225781)
  arch = (Get-LoaderError -1073741701)
  net = (Get-LoaderError -2147450730)
  ok = ($null -eq (Get-LoaderError 0))
  other = ($null -eq (Get-LoaderError 1))
  none = ($null -eq (Get-LoaderError $null))
} | ConvertTo-Json -Compress
""")
    assert "DLL was not found" in r["dll"] and r["dll"] == r["dll_unsigned"]
    assert "32/64-bit" in r["arch"] and "framework" in r["net"]
    assert r["ok"] and r["other"] and r["none"]


def test_smoke_test_states(tmp_path: Path):
    """Process handling of the app start test (event log and taskkill are Windows-only and stubbed)."""
    r = pwsh(tmp_path, r"""
function Get-WinEvent { }
function Stop-Tree([int]$RootId) { Stop-Process -Id $RootId -Force }
function Start-Sleep { }
@{
  running = (Invoke-SmokeTest @{ path = '/bin/sleep'; arguments = '30'; seconds = 3 })
  exited = (Invoke-SmokeTest @{ path = '/bin/sh'; arguments = '-c "exit 4"'; seconds = 5 })
  missing = (Invoke-SmokeTest @{ path = '/nope/app.exe' })
} | ConvertTo-Json -Compress -Depth 4
""")
    assert r["running"]["ok"] and r["running"]["still_running"] and r["running"]["ran_s"] >= 3
    assert r["exited"]["ok"] and r["exited"]["exit_code"] == 4 and not r["exited"]["still_running"]
    assert not r["missing"]["ok"] and "does not exist" in r["missing"]["problem"]


RUN_STUBS = r"""
$RunId = 'run-1234'
$ContentDir = Join-Path $RunDir 'content'
$ProgressFile = Join-Path $RunDir 'progress.jsonl'
$StateFile = Join-Path $RunDir 'state.json'
$ResultFile = Join-Path $RunDir 'result.json'
$CheckpointFile = Join-Path $RunDir 'checkpoint.json'
$UserDir = Join-Path $RunDir 'user'
$WorkDir = $RunDir
$PidFile = Join-Path $RunDir 'pids.txt'
$MaxRestarts = 3
$HarnessVersion = 3
$TaskPath = '\IntunePackager\'
$script:UserMode = $false; $script:User = $null
$global:Boot = 'boot-1'
$global:Shutdowns = 0
$global:Installed = $false
function Get-BootTime { return $global:Boot }
function Get-CimInstance { [pscustomobject]@{ Caption = 'Windows 11 Enterprise'; LastBootUpTime = (Get-Date) } }
function Get-ItemProperty { [pscustomobject]@{ DisplayVersion = '24H2'; CurrentBuild = '26100'; UBR = 1 } }
function Get-Snapshot([string]$Sid) { [ordered]@{ arp = @(); services = @() } }
function Save-Logs([datetime]$Since, [string[]]$Extra = @()) { $global:LogExtra = $Extra; return @() }
function Start-Sleep { }
function shutdown.exe { $global:Shutdowns++ }
function Wait-LoggedOnUser([int]$Seconds) { [ordered]@{ name = 'PC\user'; sid = 'S-1-5-21-1-2-3-1001'; admin = $false; profile = '/home/user' } }
function Grant-UserAccess($User) { New-Item -ItemType Directory -Force -Path $UserDir | Out-Null }
function Get-Detection([string]$Label) { $global:Labels += @($Label); [ordered]@{ detected = (& $global:Detect $Label); rules = @() } }
function Invoke-Part([string]$Name, [string]$CommandLine, [int]$Minutes) { & $global:Command $Name }
$global:Labels = @()
$spec = [ordered]@{ install_command = 'setup.exe /S'; uninstall_command = 'uninstall.exe /S'; detection_rules = @(@{ type = 'file' });
    return_codes = $null; device_restart_behavior = $env:RESTART; install_behavior = $env:BEHAVIOR }
Write-Json (Join-Path $RunDir 'spec.json') $spec
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zipDir = Join-Path $RunDir 'zipsrc'; New-Item -ItemType Directory -Force $zipDir | Out-Null; 'x' | Set-Content (Join-Path $zipDir 'setup.exe')
[IO.Compression.ZipFile]::CreateFromDirectory($zipDir, (Join-Path $RunDir 'package.zip'))
function Cmd([int]$Code) { [ordered]@{ command = 'x'; exit_code = $Code; timed_out = $false; duration_s = 1; stdout_tail = ''; stderr_tail = ''; waiting_processes = @() } }
function Out-State { [ordered]@{ state = (Get-State); shutdowns = $global:Shutdowns; labels = $global:Labels;
    checkpoint = $(if (Test-Path $CheckpointFile) { (Read-Json $CheckpointFile).phase });
    result = $(if (Test-Path $ResultFile) { Read-Json $ResultFile }) } | ConvertTo-Json -Depth 8 -Compress }
"""


def run_harness(tmp_path: Path, body: str, restart: str = "basedOnReturnCode", behavior: str = "system"):
    script = LOADER.format(harness=str(HARNESS).replace("'", "''"), run_dir=str(tmp_path)) + RUN_STUBS + body
    out = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True,
                         timeout=120, env={**__import__("os").environ, "RESTART": restart, "BEHAVIOR": behavior})
    assert out.returncode == 0, out.stderr + out.stdout
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_restart_after_3010_continues_after_boot(tmp_path: Path):
    r = run_harness(tmp_path, r"""
$global:Detect = { param($l) $l -in 'after-install-restart', 'after-install' -and $global:Phase -ne 'gone' }
$global:Command = { param($n) if ($n -eq 'install') { Cmd 3010 } else { $global:Phase = 'gone'; Cmd 0 } }
Invoke-Run
$first = Out-State
$global:Boot = 'boot-2'          # Windows restarted, the startup task runs again
Invoke-Run
@{ first = ($first | ConvertFrom-Json); second = (Out-State | ConvertFrom-Json) } | ConvertTo-Json -Depth 10 -Compress
""")
    first, second = r["first"], r["second"]
    assert first["state"] == "rebooting" and first["shutdowns"] == 1 and first["checkpoint"] == "install-restart"
    res = second["result"]
    assert second["state"] == "done" and second["checkpoint"] is None and res["passed"] is True, res
    assert res["restarts"] == ["after the install (exit code 3010 = softReboot)"]
    assert res["detection_after_install_restart"]["detected"] is True
    assert second["labels"] == ["before", "after-install", "after-install-restart", "after-uninstall"]


def test_installer_restarting_by_itself_is_an_issue(tmp_path: Path):
    r = run_harness(tmp_path, r"""
$global:Detect = { param($l) $l -eq 'after-install-restart' }
$global:Command = { param($n) if ($n -eq 'install') { $global:Boot = 'boot-2'; throw 'killed by the restart' } else { Cmd 0 } }
try { Invoke-Run } catch { }
$global:Command = { param($n) Cmd 0 }
Invoke-Run
Out-State
""")
    res = r["result"]
    assert r["state"] == "done" and res["passed"] is False
    assert res["install"]["interpreted"] == "restarted" and res["install"]["restarted_by_installer"] is True
    assert any("restarted Windows by itself" in i for i in res["issues"]), res["issues"]
    assert res["restarts"] == ["during the install, by the installer"]


def test_installer_restart_allowed_by_restart_behavior(tmp_path: Path):
    r = run_harness(tmp_path, r"""
$global:Detect = { param($l) $l -eq 'after-install-restart' }
$global:Command = { param($n) if ($n -eq 'install') { $global:Boot = 'boot-2'; throw 'killed' } else { Cmd 0 } }
try { Invoke-Run } catch { }
Invoke-Run
Out-State
""", restart="allow")
    assert r["result"]["passed"] is True, r["result"]["issues"]
    assert any("restart behavior allows" in n for n in r["result"]["notes"])


def test_suppress_does_not_restart(tmp_path: Path):
    r = run_harness(tmp_path, r"""
$global:Detect = { param($l) $l -eq 'after-install' }
$global:Command = { param($n) if ($n -eq 'install') { Cmd 3010 } else { Cmd 0 } }
Invoke-Run
Out-State
""", restart="suppress")
    assert r["shutdowns"] == 0 and r["state"] == "done" and r["result"]["passed"] is True
    assert any("No specific action" in n for n in r["result"]["notes"])


def test_detected_only_after_restart_is_a_note(tmp_path: Path):
    r = run_harness(tmp_path, r"""
$global:Detect = { param($l) $l -eq 'after-install-restart' }
$global:Command = { param($n) if ($n -eq 'install') { Cmd 1641 } else { Cmd 0 } }
Invoke-Run
$global:Boot = 'boot-2'
Invoke-Run
Out-State
""")
    res = r["result"]
    assert res["passed"] is True and any("only after the restart" in n for n in res["notes"])


def test_harness_stopped_without_restart_is_an_error(tmp_path: Path):
    r = run_harness(tmp_path, r"""
$global:Detect = { param($l) $false }
$global:Command = { param($n) throw 'harness killed' }
try { Invoke-Run } catch { }
try { Invoke-Run; $msg = 'no error' } catch { $msg = $_.Exception.Message }
@{ msg = $msg } | ConvertTo-Json -Compress
""")
    assert "stopped unexpectedly" in r["msg"]


def test_user_context_run(tmp_path: Path):
    r = run_harness(tmp_path, r"""
$global:Detect = { param($l) $l -eq 'after-install' }
$global:Command = { param($n) Cmd 0 }
Invoke-Run
$o = Out-State | ConvertFrom-Json
$o | Add-Member label (Get-ContextLabel)
$o | Add-Member extra $global:LogExtra
$o | ConvertTo-Json -Depth 8 -Compress
""", behavior="user")
    res = r["result"]
    assert res["context"] == "user" and res["user"] == {"name": "PC\\user", "admin": False}
    assert r["label"] == "as PC\\user" and res["passed"] is True
    assert len(r["extra"]) == 1 and r["extra"][0].startswith("/home/user") and r["extra"][0].endswith("Temp")
