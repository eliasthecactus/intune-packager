"""Run with: .venv/bin/python -m pytest -q"""
import json
import struct
from pathlib import Path

from app import dependencies
from app.agent import PackagingAgent, Workspace
from app.output import build_readme, normalize_dependencies


def make_pe(path: Path, imports: list[str], machine: int = 0x8664, extra: bytes = b"") -> Path:
    """Write a minimal PE32+ file whose import table references `imports` (one ordinal import each)."""
    sect_rva, sect_off, sect_size = 0x1000, 0x200, 0x400
    n = len(imports)
    desc_size = 20 * (n + 1)
    thunks_at = desc_size
    names_at = thunks_at + 16 * n
    sect = bytearray(sect_size)
    pos = names_at
    for i, dll in enumerate(imports):
        thunk_rva = sect_rva + thunks_at + 16 * i
        name_rva = sect_rva + pos
        struct.pack_into("<IIIII", sect, 20 * i, thunk_rva, 0, 0, name_rva, thunk_rva)
        struct.pack_into("<QQ", sect, thunks_at + 16 * i, 0x8000000000000001, 0)
        raw = dll.encode() + b"\0"
        sect[pos:pos + len(raw)] = raw
        pos += len(raw)

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    file_header = struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 240, 0x22)
    opt = bytearray(240)
    struct.pack_into("<HBBIIIII", opt, 0, 0x20B, 14, 0, 0x200, 0, 0, 0x1000, 0x1000)
    struct.pack_into("<QII", opt, 24, 0x140000000, 0x1000, 0x200)
    struct.pack_into("<HHHHHH", opt, 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<IIII", opt, 52, 0, 0x2000, 0x200, 0)
    struct.pack_into("<HH", opt, 68, 3, 0x8160)
    struct.pack_into("<QQQQII", opt, 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    struct.pack_into("<II", opt, 112 + 8, sect_rva, desc_size)  # data directory 1 = imports
    section = struct.pack("<8sIIIIIIHHI", b".idata", sect_size, sect_rva, sect_size, sect_off, 0, 0, 0, 0, 0xC0000040)
    header = bytes(dos) + b"PE\0\0" + file_header + bytes(opt) + section
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(header.ljust(sect_off, b"\0") + bytes(sect) + extra)
    return path


def test_vc_runtime_detected_per_architecture(tmp_path: Path):
    make_pe(tmp_path / "app" / "app.exe", ["KERNEL32.dll", "VCRUNTIME140.dll", "MSVCP140.dll"])
    make_pe(tmp_path / "app" / "helper32.exe", ["msvcr120.dll"], machine=0x14C)
    result = dependencies.scan(tmp_path / "app", tmp_path)
    names = {h["dependency"] for h in result["hints"]}
    assert "Microsoft Visual C++ 2015-2022 Redistributable (x64)" in names
    # helper is declared x86 in the header even though the optional header is PE32+; arch comes from Machine
    assert any(n.startswith("Microsoft Visual C++ 2013 Redistributable") for n in names)
    vc = next(h for h in result["hints"] if "2015-2022" in h["dependency"])
    assert vc["architecture"] == "x64" and "app/app.exe imports msvcp140.dll, vcruntime140.dll" in vc["evidence"]


def test_app_local_runtime_is_flagged(tmp_path: Path):
    make_pe(tmp_path / "app" / "app.exe", ["VCRUNTIME140.dll"])
    (tmp_path / "app" / "vcruntime140.dll").write_bytes(b"not really a dll")
    hint = dependencies.scan(tmp_path / "app", tmp_path)["hints"][0]
    assert hint["app_local_copies"] == ["vcruntime140.dll"] and "app-local" in hint["note"]


def test_installer_stub_is_skipped(tmp_path: Path):
    make_pe(tmp_path / "setup.exe", ["VCRUNTIME140.dll"], extra=b"Nullsoft.NSIS" + b"\0" * 70_000)
    result = dependencies.scan(tmp_path, tmp_path)
    assert result["hints"] == [] and result["skipped_setup_programs"] == ["setup.exe"]


def test_runtimeconfig_and_jar(tmp_path: Path):
    (tmp_path / "App.runtimeconfig.json").write_text(json.dumps(
        {"runtimeOptions": {"tfm": "net8.0", "framework": {"name": "Microsoft.WindowsDesktop.App", "version": "8.0.0"}}}))
    (tmp_path / "SelfContained.runtimeconfig.json").write_text(json.dumps(
        {"runtimeOptions": {"includedFrameworks": [{"name": "Microsoft.NETCore.App", "version": "8.0.1"}]}}))
    (tmp_path / "tool.jar").write_bytes(b"PK\x03\x04")
    names = {h["dependency"] for h in dependencies.scan(tmp_path, tmp_path)["hints"]}
    assert names == {".NET Desktop Runtime 8.0.0", "Java Runtime Environment"}


def test_runtime_product_names():
    assert dependencies.is_runtime_product("Microsoft Visual C++ 2015-2022 Redistributable (x64)")
    assert dependencies.is_runtime_product(".NET Desktop Runtime 8")
    assert not dependencies.is_runtime_product("Notepad++")


def _finish(**kw):
    base = {
        "feasible": True, "language": "en", "summary": "ok", "app": {"name": "Acme Viewer"}, "setup_file": "install.ps1",
        "install_command": "powershell.exe -File .\\install.ps1", "uninstall_command": "powershell.exe -File .\\uninstall.ps1",
        "detection_rules": [{"type": "file", "path": "C:\\Acme", "file_or_folder": "viewer.exe", "file_method": "exists"}],
    }
    return {**base, **kw}


def test_bundled_redist_is_rejected_unless_allowed(tmp_path: Path):
    ws = Workspace(tmp_path / "job")
    (ws.source / "install.ps1").write_text("x")
    (ws.source / "acme.msi").write_bytes(b"x")
    agent = PackagingAgent(ws, lambda *_: None, 10)
    agent.uploaded = {"acme.msi"}
    (ws.source / "VC_redist.x64.exe").write_bytes(b"x")  # the agent added it itself
    assert any("must not be bundled" in p for p in agent.validate_finish(_finish()))
    ok = _finish(dependencies=[{"name": "VC++", "impact": "app_fails", "reason": "user asked", "provided_by": "bundled"}])
    assert agent.validate_finish(ok) == []

    allowed = PackagingAgent(ws, lambda *_: None, 10, allow_bundle=True)
    assert allowed.validate_finish(_finish()) == []
    assert "BUNDLE prerequisites" in allowed.system_prompt and "{bundle_policy}" not in allowed.system_prompt


def test_user_uploaded_or_packaged_runtime_is_fine(tmp_path: Path):
    ws = Workspace(tmp_path / "job")
    (ws.source / "install.ps1").write_text("x")
    (ws.source / "vc_redist.x64.exe").write_bytes(b"x")
    agent = PackagingAgent(ws, lambda *_: None, 10)
    agent.uploaded = {"vc_redist.x64.exe", "install.ps1"}
    assert agent.validate_finish(_finish()) == []
    agent.uploaded = set()
    assert agent.validate_finish(_finish(app={"name": "Microsoft Visual C++ 2015-2022 Redistributable (x64)"})) == []


def test_readme_lists_dependencies_first(tmp_path: Path):
    deps = normalize_dependencies([
        {"name": "Microsoft Visual C++ 2015-2022 Redistributable (x86)", "impact": "app_fails", "reason": "imports VCRUNTIME140.dll",
         "provided_by": "intune_dependency", "min_version": "14.30", "architecture": "x86"},
        {"name": ".NET Framework 4.8", "impact": "app_fails", "reason": "targets v4.8", "provided_by": "preinstalled"},
        "Old style string dependency",
    ])
    readme = build_readme(_finish(dependencies=deps), [], "a.intunewin", {})
    assert "needs **2 prerequisites**" in readme
    assert readme.index("## Dependencies") < readme.index("## Program")
    assert "| Without it | App does not start / crashes |" in readme
    de = build_readme(_finish(language="de", dependencies=deps[:1]), [], "a.intunewin", {})
    assert "braucht **1 Voraussetzung**" in de
