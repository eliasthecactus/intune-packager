"""Static detection of runtime prerequisites (VC++ runtimes, .NET, Java, WebView2, ...).

Nothing here executes files. The result is a list of *hints* for the agent: it still has to confirm
them (vendor docs, release notes) before it reports them as dependencies of the package.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pefile

from . import analysis

MAX_PE_FILES = 300
MAX_PE_BYTES = 256 * 1024 * 1024
MAX_MANAGED_SCAN = 64 * 1024 * 1024

# DLL name (lowercase, regex) -> (dependency key, display name, short reason)
DLL_RULES: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r"^(vcruntime140(_1|_threads)?|msvcp140(_1|_2|_atomic_wait|_codecvt_ids)?|concrt140|vccorlib140|mfc140u?|mfcm140u?|vcomp140|vcamp140)\.dll$"),
     "vcredist-14", "Microsoft Visual C++ 2015-2022 Redistributable"),
    (re.compile(r"^(msvcr120|msvcp120|mfc120u?|vccorlib120|vcomp120)\.dll$"), "vcredist-2013", "Microsoft Visual C++ 2013 Redistributable"),
    (re.compile(r"^(msvcr110|msvcp110|mfc110u?|vccorlib110|vcomp110)\.dll$"), "vcredist-2012", "Microsoft Visual C++ 2012 Redistributable"),
    (re.compile(r"^(msvcr100|msvcp100|mfc100u?|vcomp100)\.dll$"), "vcredist-2010", "Microsoft Visual C++ 2010 Redistributable"),
    (re.compile(r"^(msvcr90|msvcp90|mfc90u?|vcomp90)\.dll$"), "vcredist-2008", "Microsoft Visual C++ 2008 Redistributable"),
    (re.compile(r"^(msvcr80|msvcp80|mfc80u?)\.dll$"), "vcredist-2005", "Microsoft Visual C++ 2005 Redistributable"),
    (re.compile(r"^(d3dx9_\d+|d3dx10_\d+|d3dx11_\d+|xinput1_[123]|xaudio2_[0-7]|d3dcompiler_(3\d|4[0-3]))\.dll$"),
     "directx-june2010", "DirectX End-User Runtime (June 2010)"),
    (re.compile(r"^webview2loader\.dll$"), "webview2", "Microsoft Edge WebView2 Runtime"),
    (re.compile(r"^jvm\.dll$"), "java", "Java Runtime Environment"),
    (re.compile(r"^(msodbcsql1[78]|sqlncli1[01])\.dll$"), "sql-odbc", "Microsoft ODBC Driver / SQL Server Native Client"),
]

# keys whose DLLs are architecture specific (the redistributable must match the binary)
ARCH_SPECIFIC = {"vcredist-14", "vcredist-2013", "vcredist-2012", "vcredist-2010", "vcredist-2008", "vcredist-2005", "sql-odbc"}

NET_FRAMEWORK_RE = re.compile(rb"\.NETFramework,Version=v(\d+(?:\.\d+){1,2})")
NET_CORE_RE = re.compile(rb"\.NETCoreApp,Version=v(\d+(?:\.\d+)+)")
NET_STANDARD_RE = re.compile(rb"\.NETStandard,Version=v\d")
NET_RUNTIMES = {
    "Microsoft.NETCore.App": ".NET Runtime",
    "Microsoft.WindowsDesktop.App": ".NET Desktop Runtime",
    "Microsoft.AspNetCore.App": "ASP.NET Core Runtime",
}

# file names of common redistributable installers, used to spot bundled prerequisites
REDIST_INSTALLER_RE = re.compile(
    r"(vc_?redist|vcredist|ndp\d+|dotnetfx|netfx|dotnet-runtime|windowsdesktop-runtime|aspnetcore-runtime|"
    r"dotnet-hosting|microsoftedgewebview2|webview2|directx_?jun|dxsetup|jre-|jdk-|openjdk|temurin|"
    r"accessdatabaseengine|msodbcsql|sqlncli|vstor|visualc|vc\d{4}redist)", re.I)

RUNTIME_PRODUCT_RE = re.compile(
    r"(visual c\+\+.*redist|\.net (framework|runtime|desktop runtime)|asp\.net core (runtime|hosting)|webview2|"
    r"directx.*runtime|java (runtime|se)|\bjre\b|\bjdk\b|openjdk|temurin|access database engine|odbc driver|"
    r"sql server native client|visual studio 2010 tools for office)", re.I)


def is_runtime_product(name: str) -> bool:
    """True when the app being packaged is itself a runtime/prerequisite."""
    return bool(RUNTIME_PRODUCT_RE.search(name or ""))


def _arch(pe: pefile.PE) -> str:
    return {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64", 0x1C4: "arm"}.get(pe.FILE_HEADER.Machine, "unknown")


def _imports(pe: pefile.PE) -> list[str]:
    names: list[str] = []
    for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for entry in getattr(pe, attr, []) or []:
            dll = entry.dll.decode("latin-1", "replace") if isinstance(entry.dll, bytes) else str(entry.dll)
            names.append(dll.lower())
    return names


def _clr_version(pe: pefile.PE) -> str | None:
    """Metadata version string of a managed assembly (e.g. v4.0.30319), None for native code."""
    com = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
    if not com.VirtualAddress or not com.Size:
        return None
    try:
        cor = pe.get_data(com.VirtualAddress, 72)
        md_rva = int.from_bytes(cor[8:12], "little")
        md = pe.get_data(md_rva, 16 + 256)
        if md[:4] != b"BSJB":
            return "managed"
        length = int.from_bytes(md[12:16], "little")
        return md[16:16 + min(length, 255)].split(b"\0", 1)[0].decode("ascii", "replace") or "managed"
    except Exception:
        return "managed"


def _sxs_vc_assemblies(pe: pefile.PE) -> list[str]:
    """VC++ 2005/2008 runtimes are referenced through the side-by-side manifest, not only the import table."""
    manifest = analysis._pe_manifest(pe) or ""
    return re.findall(r'name="Microsoft\.VC(80|90)\.(?:CRT|MFC|ATL|OpenMP)"', manifest)


def _is_installer(path: Path, pe: pefile.PE) -> bool:
    overlay = pe.get_overlay_data_start_offset()
    if not overlay or path.stat().st_size - overlay < 64 * 1024:
        return False
    return bool(analysis._scan_markers(path, overlay))


class _Collector:
    def __init__(self) -> None:
        self.items: dict[str, dict] = {}

    def add(self, key: str, name: str, evidence: str, **extra) -> None:
        item = self.items.setdefault(key, {"dependency": name, "evidence": []})
        if evidence not in item["evidence"] and len(item["evidence"]) < 6:
            item["evidence"].append(evidence)
        for k, v in extra.items():
            if isinstance(v, list):
                item.setdefault(k, [])
                item[k] += [x for x in v if x not in item[k]]
            elif v is not None:
                item.setdefault(k, v)


def scan(base: Path, root: Path) -> dict:
    """Scan a file or folder for prerequisite hints. Paths in the result are relative to `root`."""
    files = [base] if base.is_file() else [p for p in sorted(base.rglob("*")) if p.is_file()]
    local_dlls = {p.name.lower() for p in files if p.suffix.lower() == ".dll"}
    # .NET: libraries say little about what the app needs; the exes and runtimeconfig files decide.
    has_exe = any(p.suffix.lower() == ".exe" for p in files)
    runtimeconfigs = [p for p in files if p.name.lower().endswith(".runtimeconfig.json")]
    self_contained = bool({"coreclr.dll", "system.private.corelib.dll", "hostpolicy.dll"} & local_dlls) or any(
        "includedFrameworks" in analysis.read_text(p, 200_000) for p in runtimeconfigs)
    net_ctx = {"self_contained": self_contained, "has_runtimeconfig": bool(runtimeconfigs)}
    out = _Collector()
    skipped_installers: list[str] = []
    bundled_redists: list[str] = []
    pe_count = 0

    def rel(p: Path) -> str:
        try:
            return p.relative_to(root).as_posix()
        except ValueError:
            return p.name

    for path in files:
        name = path.name.lower()
        suffix = path.suffix.lower()
        if REDIST_INSTALLER_RE.search(name) and suffix in (".exe", ".msi", ".msu", ".zip"):
            bundled_redists.append(rel(path))

        if suffix == ".json" and name.endswith(".runtimeconfig.json"):
            _runtimeconfig(path, rel(path), out)
            continue
        if suffix == ".jar" and not any(f.name.lower() in ("java.exe", "javaw.exe") for f in files):
            out.add("java", "Java Runtime Environment", f"{rel(path)} is a Java archive and no Java runtime is shipped next to it")
            continue
        if suffix in (".msix", ".appx", ".msixbundle", ".appxbundle"):
            _msix(path, rel(path), out)
            continue
        if suffix == ".msi":
            _msi(path, rel(path), out)
            continue
        if suffix not in (".exe", ".dll") or pe_count >= MAX_PE_FILES or path.stat().st_size > MAX_PE_BYTES:
            continue
        if analysis.detect_kind(path) != "pe":
            continue
        pe_count += 1
        try:
            pe = pefile.PE(str(path), fast_load=True)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
            ])
        except Exception:
            continue
        try:
            if suffix == ".exe" and _is_installer(path, pe):
                skipped_installers.append(rel(path))
                continue
            arch = _arch(pe)
            hits: dict[str, list[str]] = {}
            for dll in _imports(pe):
                for rx, key, _name in DLL_RULES:
                    if rx.match(dll):
                        hits.setdefault(key, []).append(dll)
            for ver in _sxs_vc_assemblies(pe):
                hits.setdefault("vcredist-2005" if ver == "80" else "vcredist-2008", []).append(f"Microsoft.VC{ver}.CRT (SxS manifest)")
            for key, dlls in hits.items():
                display = next(n for _rx, k, n in DLL_RULES if k == key)
                dlls = sorted(set(dlls))
                app_local = [d for d in dlls if d in local_dlls]
                full_key = f"{key}-{arch}" if key in ARCH_SPECIFIC else key
                label = f"{display} ({arch})" if key in ARCH_SPECIFIC else display
                out.add(full_key, label, f"{rel(path)} imports {', '.join(dlls)}",
                        architecture=arch if key in ARCH_SPECIFIC else None,
                        app_local_copies=app_local)
            clr = _clr_version(pe)
            if clr and (suffix == ".exe" or not has_exe):
                _managed(path, rel(path), clr, out, net_ctx)
        finally:
            pe.close()

    hints = list(out.items.values())
    for item in hints:
        if item.get("app_local_copies"):
            item["note"] = ("The DLL(s) " + ", ".join(item["app_local_copies"]) + " are shipped next to the binaries "
                            "(app-local), so the redistributable is probably not needed. Check that all imported runtime DLLs are present.")
        else:
            item.pop("app_local_copies", None)
    return {
        "hints": hints,
        "redistributable_installers_found": bundled_redists,
        "skipped_setup_programs": skipped_installers,
        "pe_files_scanned": pe_count,
        "note": ("Static hints only. Confirm each one (vendor system requirements, release notes) before listing it. "
                 "Setup programs are skipped because their own imports say nothing about the installed app: extract them "
                 "and scan the extracted folder." if skipped_installers else "Static hints only. Confirm each one before listing it."),
    }


def _managed(path: Path, rel: str, clr: str, out: _Collector, ctx: dict) -> None:
    sample = b""
    try:
        with path.open("rb") as f:
            sample = f.read(MAX_MANAGED_SCAN)
    except OSError:
        pass
    if m := NET_CORE_RE.search(sample):
        # *.runtimeconfig.json is more precise (and handled separately); self-contained apps bring the runtime
        if not ctx["self_contained"] and not ctx["has_runtimeconfig"]:
            out.add("dotnet", f".NET {m.group(1).decode()} Runtime", f"{rel} targets .NETCoreApp v{m.group(1).decode()} "
                    "(no runtimeconfig.json found; could also be a single-file or self-contained build)")
        return
    if NET_STANDARD_RE.search(sample):
        return  # .NET Standard library: the hosting app decides the runtime
    if m := NET_FRAMEWORK_RE.search(sample):
        version = m.group(1).decode()
        out.add("netfx", f".NET Framework {version}", f"{rel} targets .NET Framework v{version}",
                note="Windows 10 22H2 and Windows 11 include .NET Framework 4.8/4.8.1; 3.5 is an optional Windows feature.")
        return
    if clr.startswith("v2.") or clr.startswith("v1."):
        out.add("netfx35", ".NET Framework 3.5 (includes 2.0)", f"{rel} is a .NET {clr} assembly",
                note="Optional Windows feature: enable via DISM/Windows feature, not part of a default install.")
    elif clr.startswith("v4."):
        out.add("netfx", ".NET Framework 4.x", f"{rel} is a .NET {clr} assembly (target version not found)")


def _runtimeconfig(path: Path, rel: str, out: _Collector) -> None:
    try:
        data = json.loads(analysis.read_text(path, 200_000))
    except (json.JSONDecodeError, OSError):
        return
    opts = data.get("runtimeOptions") or {}
    if opts.get("includedFrameworks"):
        return  # self-contained: the runtime ships with the app
    frameworks = opts.get("frameworks") or ([opts["framework"]] if opts.get("framework") else [])
    for fw in frameworks:
        name, version = fw.get("name", ""), fw.get("version", "")
        display = NET_RUNTIMES.get(name, name)
        major = ".".join(version.split(".")[:1]) if version else ""
        out.add(f"dotnet-{name}-{major}", f"{display} {version}".strip(), f"{rel} requires {name} {version}",
                note="Framework-dependent .NET app: the matching runtime (same major version, x64/x86/arm64 like the app) must be installed.")


def _msix(path: Path, rel: str, out: _Collector) -> None:
    manifest = analysis.msix_manifest(path)
    if not manifest:
        return
    try:
        tree = ET.fromstring(manifest)
    except ET.ParseError:
        return
    for el in tree.iter():
        if el.tag.endswith("PackageDependency"):
            name, minv = el.get("Name", ""), el.get("MinVersion", "")
            out.add(f"msix-{name}", f"{name} (framework package)", f"{rel} declares PackageDependency {name} >= {minv}",
                    note="MSIX framework packages must be installed first (or provided in the Intune line-of-business app as a dependency).")


def _msi(path: Path, rel: str, out: _Collector) -> None:
    if not analysis.MSIINFO:
        return
    text = analysis.msi_table(path, "LaunchCondition", 6000)
    for line in text.splitlines()[3:]:
        if "\t" not in line:
            continue
        cond, msg = line.split("\t", 1)
        if re.search(r"NETFRAMEWORK|DOTNET|NETCORE|VCREDIST|VC_?RUNTIME|JAVA|JRE|WEBVIEW|SQL|ODBC|DIRECTX|ACCESS|OFFICE|OLEDB", cond + " " + msg, re.I):
            out.add(f"msi-launch-{cond.strip()}", f"MSI launch condition: {msg.strip()[:160]}",
                    f"{rel} LaunchCondition `{cond.strip()[:200]}` - the MSI refuses to install when it is false")
