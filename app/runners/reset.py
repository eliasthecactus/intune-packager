"""Bringing a test machine back to a clean state before a test (snapshot rollback)."""
from __future__ import annotations

import asyncio

import httpx

from . import ssh
from .base import Emit, Field, RunnerContext, RunnerError

RESET_FIELDS = [
    Field("reset_mode", "Reset before each test", "select", default="none", group="Reset",
          options=[["none", "No reset (uninstall only)"], ["ssh", "Run a command on the hypervisor (SSH)"],
                   ["webhook", "Call a URL (e.g. Proxmox API)"]],
          help="Without a reset, leftovers of earlier tests can hide problems. With a VM, roll back to a clean snapshot."),
    Field("reset_ssh_host", "Hypervisor host", placeholder="pve.lab.local", required=True,
          show_if={"reset_mode": ["ssh"]}, group="Reset"),
    Field("reset_ssh_port", "Hypervisor SSH port", "number", default=22, show_if={"reset_mode": ["ssh"]}, group="Reset"),
    Field("reset_ssh_user", "Hypervisor user", placeholder="root", required=True,
          show_if={"reset_mode": ["ssh"]}, group="Reset",
          help="Add this runner's public key to that user's authorized_keys on the hypervisor."),
    Field("reset_ssh_command", "Reset command", placeholder="qm rollback 120 clean && qm start 120", required=True,
          show_if={"reset_mode": ["ssh"]}, group="Reset",
          help="Must exit with 0. Hyper-V: powershell -c \"Restore-VMCheckpoint -VMName pkg-test -Name clean -Confirm:$false; Start-VM pkg-test\""),
    Field("reset_webhook_url", "Reset URL", placeholder="https://pve:8006/api2/json/nodes/pve/qemu/120/snapshot/clean/rollback",
          required=True, show_if={"reset_mode": ["webhook"]}, group="Reset"),
    Field("reset_webhook_method", "HTTP method", "select", default="POST", options=[["POST", "POST"], ["PUT", "PUT"], ["GET", "GET"]],
          show_if={"reset_mode": ["webhook"]}, group="Reset"),
    Field("reset_webhook_header", "Auth header", "password", secret=True, placeholder="Authorization: PVEAPIToken=user@pam!packager=…",
          show_if={"reset_mode": ["webhook"]}, group="Reset", help="Optional. Format: Name: value"),
    Field("reset_webhook_body", "JSON body", "textarea", placeholder='{"start": 1}', show_if={"reset_mode": ["webhook"]}, group="Reset",
          help="Optional. Proxmox: {\"start\": 1} starts the VM after the rollback."),
    Field("reset_verify_tls", "Verify TLS certificate", "checkbox", default=True, show_if={"reset_mode": ["webhook"]}, group="Reset",
          help="Turn off only for a hypervisor with a self-signed certificate in your own network."),
    Field("reset_wait_seconds", "Wait after reset (seconds)", "number", default=45, show_if={"reset_mode": ["ssh", "webhook"]},
          group="Reset", help="Time for the rollback to finish before the runner tries to connect again."),
]


async def reset(ctx: RunnerContext, emit: Emit) -> bool:
    """Run the configured reset. Returns True if a reset happened."""
    mode = ctx.value("reset_mode", "none")
    if mode == "none":
        return False
    emit("Resetting the test machine")
    if mode == "ssh":
        host = ctx.value("reset_ssh_host")
        port = int(ctx.value("reset_ssh_port", 22))
        conn = await ssh.connect(ctx, host, port, ctx.value("reset_ssh_user"), f"reset:{host}:{port}")
        async with conn:
            code, out, err = await ssh.run(conn, ctx.value("reset_ssh_command"), timeout=600)
        if code != 0:
            raise RunnerError(f"reset command failed with exit code {code}: {(err or out).strip()[-400:]}")
    elif mode == "webhook":
        headers = {}
        header = ctx.value("reset_webhook_header")
        if header:
            name, _, value = header.partition(":")
            headers[name.strip()] = value.strip()
        body = ctx.value("reset_webhook_body")
        if body:
            headers["Content-Type"] = "application/json"
        try:
            async with httpx.AsyncClient(verify=bool(ctx.value("reset_verify_tls", True)), timeout=60) as client:
                res = await client.request(ctx.value("reset_webhook_method", "POST"), ctx.value("reset_webhook_url"),
                                           headers=headers, content=body.encode() if body else None)
        except httpx.HTTPError as exc:
            raise RunnerError(f"reset URL not reachable: {exc}") from exc
        if res.status_code >= 300:
            raise RunnerError(f"reset URL answered {res.status_code}: {res.text[:300]}")
    wait = int(ctx.value("reset_wait_seconds", 45))
    emit(f"Waiting {wait} s for the machine to come back")
    await asyncio.sleep(wait)
    return True
