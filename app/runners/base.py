"""Runner plugin interface.

A runner is something that can install a generated package on a real Windows and report what happened.
Each runner *type* is a plugin: it describes its configuration fields (the settings page builds its form
from them), what the target needs, how to check the connection and how to run one test.
"""
from __future__ import annotations

import re
import time
import zipfile
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

Emit = Callable[[str], None]


class RunnerError(Exception):
    """A problem with the runner or the target machine (shown to the user as is)."""


@dataclass
class Field:
    name: str
    label: str
    kind: str = "text"  # text | number | password | select | checkbox | textarea
    required: bool = False
    secret: bool = False  # stored encrypted, never sent back to the browser
    default: Any = None
    placeholder: str = ""
    help: str = ""
    options: list[list[str]] = field(default_factory=list)  # [[value, label], ...] for select
    show_if: dict[str, list[str]] | None = None  # only relevant when another field has one of these values
    group: str = ""

    def public(self) -> dict:
        return asdict(self)


@dataclass
class CheckResult:
    online: bool
    message: str
    capabilities: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


class RunnerContext:
    """What a plugin gets for one runner: its config, decrypted secrets and a way to pin host keys."""

    def __init__(self, runner: dict, save_host_keys: Callable[[dict], None]):
        self.id: str = runner["id"]
        self.name: str = runner["name"]
        self.config: dict = runner.get("config") or {}
        self.secrets: dict = runner.get("secrets") or {}
        self.public_key: str | None = runner.get("public_key")
        self.host_keys: dict = dict(runner.get("host_keys") or {})
        self._save_host_keys = save_host_keys

    def pin_host_key(self, name: str, key: str) -> None:
        self.host_keys[name] = key
        self._save_host_keys(self.host_keys)

    def value(self, name: str, default: Any = None) -> Any:
        if name in self.secrets:
            return self.secrets[name]
        value = self.config.get(name)
        return default if value in (None, "") else value


class RunnerPlugin(ABC):
    type_id: str = ""
    label: str = ""
    description: str = ""
    icon: str = "server"
    requirements: list[str] = []
    fields: list[Field] = []
    uses_ssh_key: bool = True  # the packager generates a key pair per runner
    # How the settings page presents setup_script(): intro text (may contain {user}), label, file extension
    setup_info: dict = {"intro": "Run the setup script once on the target. Read it before you run it.",
                        "label": "Setup script", "ext": "txt"}
    has_setup_script: bool = True
    # Step 2 on the settings page: how the packager learns to trust the target
    trust_text: str = ("Check the connection. On first contact the machine's host key is saved; later connections "
                       "must present the same key.")

    # ---------------------------------------------------------------- config
    def split_config(self, values: dict, previous_secrets: dict | None = None) -> tuple[dict, dict, list[str]]:
        """Validate form values. Returns (config, secrets, problems). Empty secret fields keep the old value."""
        config: dict = {}
        secrets: dict = {k: v for k, v in (previous_secrets or {}).items()}
        problems: list[str] = []
        for f in self.fields:
            raw = values.get(f.name)
            if f.kind == "checkbox":
                value: Any = bool(raw) if raw is not None else bool(f.default)
            elif f.kind == "number":
                if raw in (None, ""):
                    value = f.default
                else:
                    try:
                        value = int(raw)
                    except (TypeError, ValueError):
                        problems.append(f"{f.label} must be a number")
                        continue
            else:
                value = str(raw).strip() if raw is not None else ""
                if f.kind == "select" and value and value not in [o[0] for o in f.options]:
                    problems.append(f"{f.label}: invalid choice")
                    continue
                if not value and f.default is not None and not f.secret:
                    value = f.default
            visible = self._visible(f, values)
            if f.secret:
                if value:
                    secrets[f.name] = value
                elif values.get(f"{f.name}__clear"):
                    secrets.pop(f.name, None)
                if visible and f.required and not secrets.get(f.name):
                    problems.append(f"{f.label} is required")
                continue
            if visible and f.required and value in ("", None):
                problems.append(f"{f.label} is required")
            config[f.name] = value
        problems += self.validate(config, secrets)
        return config, secrets, problems

    def _visible(self, f: Field, values: dict) -> bool:
        if not f.show_if:
            return True
        return all(str(values.get(k) or self._default(k)) in allowed for k, allowed in f.show_if.items())

    def _default(self, name: str) -> Any:
        return next((f.default for f in self.fields if f.name == name), "")

    def validate(self, config: dict, secrets: dict) -> list[str]:
        return []

    def slots(self, config: dict) -> int:
        return 1

    def describe(self) -> dict:
        return {
            "type": self.type_id, "label": self.label, "description": self.description, "icon": self.icon,
            "requirements": self.requirements, "fields": [f.public() for f in self.fields],
            "uses_ssh_key": self.uses_ssh_key, "setup_info": self.setup_info,
            "has_setup_script": self.has_setup_script, "trust_text": self.trust_text,
        }

    def summary(self, config: dict) -> str:
        """One line for the runner list."""
        return ""

    def setup_script(self, ctx: RunnerContext) -> str | None:
        """A script the admin runs once on the target to prepare it."""
        return None

    # ------------------------------------------------------------- behaviour
    @abstractmethod
    async def check(self, ctx: RunnerContext) -> CheckResult:
        ...

    @abstractmethod
    async def run_test(self, ctx: RunnerContext, run_id: str, spec: dict, package_zip: Path, out_dir: Path,
                       emit: Emit, live: "Live | None" = None) -> dict:
        """Install, detect, uninstall, detect. Returns the harness result; logs go to out_dir.
        live: where to put screenshots of the test machine while someone watches the test (optional)."""


class Live:
    """Live view of a running test: the runner offers a screenshot now and then, but only while someone watches."""

    INTERVAL = 10.0  # seconds between screenshots

    def __init__(self, target: Any):
        self.target = target  # has watched_until, screen, screen_time (the TestRun)
        self._last = 0.0

    def wanted(self) -> bool:
        return time.time() < (getattr(self.target, "watched_until", 0) or 0) and time.monotonic() - self._last >= self.INTERVAL

    def tried(self) -> None:
        """A screenshot attempt that gave nothing (no user logged on yet, ...) also waits for the next interval."""
        self._last = time.monotonic()

    def put(self, png: bytes) -> None:
        self._last = time.monotonic()
        if png[:8] == b"\x89PNG\r\n\x1a\n":
            self.target.screen = png
            self.target.screen_time = time.time()


def add_screenshots(out_dir: Path, shots: list[str]) -> None:
    """Screenshots go into logs.zip, so the existing download and the job zip contain them."""
    with zipfile.ZipFile(out_dir / "logs.zip", "a", zipfile.ZIP_STORED) as zf:
        present = set(zf.namelist())
        for name in shots:
            if f"screenshots/{name}" not in present:
                zf.write(out_dir / name, f"screenshots/{name}")
            (out_dir / name).unlink(missing_ok=True)


SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
