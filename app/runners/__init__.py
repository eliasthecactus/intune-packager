"""Registry of runner plugins.

Built-in types are registered here. Additional types can come from installed Python packages that declare
an entry point in the group ``intune_packager.runners`` pointing to a RunnerPlugin subclass.
"""
from __future__ import annotations

import logging
from importlib.metadata import entry_points

from .base import CheckResult, Field, Live, RunnerContext, RunnerError, RunnerPlugin, add_screenshots
from .proxmox import ProxmoxRunner
from .vmhost import VmHostRunner
from .windows import WindowsMachineRunner

log = logging.getLogger(__name__)
PLUGINS: dict[str, RunnerPlugin] = {}


def register(plugin: RunnerPlugin) -> None:
    if not plugin.type_id:
        raise ValueError("runner plugin without type_id")
    PLUGINS[plugin.type_id] = plugin


def get(type_id: str) -> RunnerPlugin | None:
    return PLUGINS.get(type_id)


def _load_external() -> None:
    for ep in entry_points(group="intune_packager.runners"):
        try:
            cls = ep.load()
            register(cls())
            log.info("Loaded runner plugin %s from %s", ep.name, ep.value)
        except Exception:
            log.exception("Runner plugin %s could not be loaded", ep.name)


register(WindowsMachineRunner())
register(VmHostRunner())
register(ProxmoxRunner())
_load_external()

__all__ = ["CheckResult", "Field", "Live", "PLUGINS", "RunnerContext", "RunnerError", "RunnerPlugin", "add_screenshots", "get",
           "register"]
