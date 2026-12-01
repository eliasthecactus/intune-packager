import asyncio
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from app import jobs
from app.agent import ToolError, Workspace
from app.remediation import RemediationAgent, build_remediation_deliverable, validate_remediation

DETECT = """$ErrorActionPreference = 'Stop'
try {
    $value = Get-ItemPropertyValue -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\OneDrive' -Name 'KFMSilentOptIn'
    if ($value) { Write-Output 'KFM configured'; exit 0 }
    Write-Output 'KFM not configured'; exit 1
} catch { Write-Output 'KFM not configured'; exit 1 }
"""
REMEDIATE = """$ErrorActionPreference = 'Stop'
$TenantId = '00000000-0000-0000-0000-000000000000'
try {
    New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\OneDrive' -Force | Out-Null
    Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\OneDrive' -Name 'KFMSilentOptIn' -Value $TenantId
    Write-Output 'KFM enabled'; exit 0
} catch { Write-Output "Failed: $($_.Exception.Message)"; exit 1 }
"""
GOOD = {
    "feasible": True, "language": "en", "summary": "Enables OneDrive KFM.", "name": "OneDrive KFM",
    "description": "Turns on Known Folder Move", "detection_script": DETECT, "remediation_script": REMEDIATE,
    "run_as_logged_on_user": False, "enforce_signature_check": False, "run_in_64bit": True,
    "schedule": {"type": "daily", "interval": 1, "time": "09:00"},
}


def test_validation_accepts_good_and_rejects_bad():
    assert validate_remediation(GOOD) == []
    assert validate_remediation({"feasible": False, "language": "en", "summary": "no"}) == []
    assert validate_remediation(dict(GOOD, remediation_script="")) == []  # detection-only is fine

    bad = dict(GOOD, detection_script="Write-Output 'x'\nexit 0",
               remediation_script="Set-Thing # TODO\nRestart-Computer -Force\nRead-Host 'ok?'\nexit 0",
               schedule={"type": "hourly", "interval": 48})
    problems = " ".join(validate_remediation(bad))
    for needle in ("exit 1", "non-zero", "reboot", "user input", "placeholder", "1-23"):
        assert needle in problems, needle
    assert "name is missing" in validate_remediation(dict(GOOD, name=" "))


def test_deliverable_zip(tmp_path: Path):
    zip_path, ui = build_remediation_deliverable(dict(GOOD), tmp_path)
    names = set(zipfile.ZipFile(zip_path).namelist())
    assert names == {f"OneDrive-KFM/{n}" for n in ("detect.ps1", "remediate.ps1", "remediation.json", "README.md")}
    data = (tmp_path / "OneDrive-KFM" / "detect.ps1").read_bytes()
    assert not data.startswith(b"\xef\xbb\xbf") and b"\r\n" in data and b"\n\n" not in data.replace(b"\r\n", b"")
    assert ui["mode"] == "remediation" and ui["feasible"] and set(ui["scripts"]) == {"detect.ps1", "remediate.ps1"}
    assert ui["schedule"] == "Daily, every 1 day(s) at 09:00"
    assert "Run script in 64-bit PowerShell | Yes" in ui["readme"]


def test_bom_only_for_non_ascii_without_signature_check(tmp_path: Path):
    german = dict(GOOD, language="de", detection_script=DETECT + "# Prüfung\n")
    build_remediation_deliverable(german, tmp_path / "a")
    assert (tmp_path / "a" / "OneDrive-KFM" / "detect.ps1").read_bytes().startswith(b"\xef\xbb\xbf")
    assert not (tmp_path / "a" / "OneDrive-KFM" / "remediate.ps1").read_bytes().startswith(b"\xef\xbb\xbf")
    build_remediation_deliverable(dict(german, enforce_signature_check=True), tmp_path / "b")
    assert not (tmp_path / "b" / "OneDrive-KFM" / "detect.ps1").read_bytes().startswith(b"\xef\xbb\xbf")


def test_detection_only_and_infeasible(tmp_path: Path):
    _, ui = build_remediation_deliverable(dict(GOOD, remediation_script=""), tmp_path / "a")
    assert "remediate.ps1" not in ui["files"] and "detection only" in ui["readme"]
    _, ui = build_remediation_deliverable({"feasible": False, "language": "en", "summary": "Use a Win32 app."}, tmp_path / "b")
    assert not ui["feasible"] and ui["files"] == ["remediation.json", "README.md"]


def test_remediation_agent_cannot_write_files(tmp_path: Path):
    agent = RemediationAgent(Workspace(tmp_path / "job"), lambda *_: None, 10)
    with pytest.raises(ToolError):
        asyncio.run(agent.dispatch("write_file", {"path": "source/x.ps1", "content": "x"}))


def test_job_runs_remediation_mode(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(jobs, "settings", replace(jobs.settings, data_dir=tmp_path))

    async def fake_run(self, description, files):
        assert description == "enable KFM" and files == []
        return dict(GOOD)

    monkeypatch.setattr(RemediationAgent, "run", fake_run)

    async def go():
        manager = jobs.JobManager()
        job = manager.new_job("enable KFM", "remediation")
        await manager._run(job)
        return job

    job = asyncio.run(go())
    assert job.status == "done", job.error
    assert job.public()["mode"] == "remediation" and job.ui["mode"] == "remediation"
    assert job.zip_path.name == "OneDrive-KFM.zip" and job.logo_path is None
