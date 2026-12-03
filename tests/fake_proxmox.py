"""A small stand-in for the Proxmox VE API (httpx MockTransport) with a guest that behaves like Windows running
the test harness. Records what the runner did, so the tests can check clone, CD, start, cleanup."""
from __future__ import annotations

import base64
import io
import json
import re
import zipfile
from urllib.parse import parse_qs, unquote

import httpx

PNG = b"\x89PNG\r\n\x1a\nfake-proxmox"
TOKEN = "PVEAPIToken=ipr-packager@pve!packager=secret-uuid"


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("logs/setup.log", "line 1\nERROR something\n")
    return buf.getvalue()


class FakeProxmox:
    def __init__(self, mode: str = "ok"):
        self.mode = mode  # ok | reboot | noagent | forbidden | fail
        self.vms: dict[int, dict] = {
            9000: {"name": "win11-tpl", "template": 1, "agent": "1", "ostype": "win11", "memory": 4096, "cores": 2,
                   "scsi0": "local-lvm:base-9000-disk-0,size=64G", "ide2": "none,media=cdrom",
                   "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1"},
        }
        self.running: set[int] = set()
        self.isos: dict[str, bytes] = {}
        self.calls: list[str] = []
        self.next_id = 120
        self.pings = 0
        self.status_calls = 0
        self.execs: dict[int, dict] = {}
        self.guest_files: dict[str, str] = {}
        self.cd_files: list[str] = []

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    # ------------------------------------------------------------- routing
    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.headers.get("Authorization") != TOKEN:
            return httpx.Response(401)
        path = request.url.path.removeprefix("/api2/json")
        self.calls.append(f"{request.method} {path}")
        body = {}
        if request.headers.get("content-type", "").startswith("application/json"):
            body = json.loads(request.content or b"{}")
        try:
            return self.route(request, path, body)
        except KeyError as exc:
            return httpx.Response(500, extensions={"reason_phrase": f"missing {exc}".encode()})

    @staticmethod
    def ok(data) -> httpx.Response:
        return httpx.Response(200, json={"data": data})

    @staticmethod
    def err(code: int, reason: str) -> httpx.Response:
        return httpx.Response(code, json={"data": None}, extensions={"reason_phrase": reason.encode()})

    def task(self) -> httpx.Response:
        return self.ok("UPID:pve01:000A:0001:65000000:qmclone:120:ipr-packager@pve!packager:")

    def route(self, request: httpx.Request, path: str, body: dict) -> httpx.Response:
        m, q = request.method, parse_qs(request.url.query.decode())
        if path == "/version":
            return self.ok({"version": "8.2.4", "release": "8.2"})
        if path == "/cluster/nextid":
            self.next_id += 1
            return self.ok(str(self.next_id))
        if path.startswith("/nodes/pve01/tasks/"):
            return self.ok({"status": "stopped", "exitstatus": "OK"})
        if path == "/pools/intune-packager":
            return self.ok({"members": [{"vmid": v, "name": c.get("name"), "template": c.get("template", 0)}
                                        for v, c in self.vms.items()]})
        if path == "/nodes/pve01/storage/local/status":
            return self.ok({"content": "iso,vztmpl,backup", "active": 1})
        if path == "/nodes/pve01/storage/local/upload" and m == "POST":
            text = request.content
            name = re.search(rb'filename="([^"]+)"', text).group(1).decode()
            self.isos[f"local:iso/{name}"] = text
            return self.task()
        if path.startswith("/nodes/pve01/storage/local/content/") and m == "DELETE":
            raw = request.url.raw_path.decode().split("?")[0]  # the volume ID is one URL-encoded path segment
            self.isos.pop(unquote(raw.rsplit("/", 1)[1]))
            return self.task()
        vm = re.match(r"^/nodes/pve01/qemu/(\d+)(/.*)?$", path)
        if vm:
            return self.route_vm(m, int(vm.group(1)), vm.group(2) or "", body, q)
        return self.err(501, f"not implemented: {m} {path}")

    def route_vm(self, m: str, vmid: int, sub: str, body: dict, q: dict) -> httpx.Response:
        if vmid not in self.vms:
            return self.err(500, f"Configuration file 'nodes/pve01/qemu-server/{vmid}.conf' does not exist")
        cfg = self.vms[vmid]
        if self.mode == "forbidden" and sub == "/clone":
            return self.err(403, f"Permission check failed (/vms/{vmid}, VM.Clone)")
        if sub == "" and m == "DELETE":
            assert q.get("purge") == ["1"]
            del self.vms[vmid]
            return self.task()
        if sub == "/config" and m == "GET":
            return self.ok(cfg)
        if sub == "/config" and m == "PUT":
            cfg.update(body)
            return self.ok(None)
        if sub == "/clone":
            new = int(body["newid"])
            self.vms[new] = {k: v for k, v in cfg.items() if k != "template"} | {"name": body["name"], "pool": body.get("pool")}
            return self.task()
        if sub == "/status/start":
            self.running.add(vmid)
            return self.task()
        if sub == "/status/stop":
            self.running.discard(vmid)
            return self.task()
        if sub.startswith("/agent/"):
            return self.agent(vmid, sub.removeprefix("/agent/"), body, q)
        return self.err(501, f"not implemented: {m} {sub}")

    # --------------------------------------------------------------- guest
    def agent(self, vmid: int, cmd: str, body: dict, q: dict) -> httpx.Response:
        down = self.err(500, "QEMU guest agent is not running")
        if vmid not in self.running or self.mode == "noagent":
            return down
        if cmd == "ping":
            self.pings += 1
            return self.ok({"result": {}}) if self.pings > 1 else down
        if cmd == "get-osinfo":
            return self.ok({"result": {"pretty-name": "Windows 11 Enterprise", "kernel-release": "26100"}})
        if cmd == "exec":
            out = self.run(vmid, body["command"])
            if out is None:
                return down
            pid = len(self.execs) + 1000
            self.execs[pid] = {"exited": 1, "exitcode": 0, "out-data": out}
            return self.ok({"pid": pid})
        if cmd == "exec-status":
            return self.ok(self.execs[int(q["pid"][0])])
        if cmd == "file-read":
            name = q["file"][0]
            if name not in self.guest_files:
                return self.err(500, "guest-file-open failed: No such file")
            return self.ok({"content": self.guest_files[name], "bytes-read": len(self.guest_files[name])})
        return self.err(501, f"agent {cmd}")

    def run(self, vmid: int, args: list[str]) -> str | None:
        text = " ".join(args)
        if "-EncodedCommand" in args:
            script = base64.b64decode(args[args.index("-EncodedCommand") + 1]).decode("utf-16-le")
            if "ipr-run.txt" in script:  # bootstrap: the CD must be attached and hold the files
                cd = next(v for k, v in self.vms[vmid].items() if k.startswith(("ide", "sata")) and "iso/ipr-" in str(v))
                volid = cd.split(",")[0]
                iso = self.isos[volid]
                self.cd_files = sorted(n for n in ("Invoke-PackageTest.ps1", "spec.json", "package.zip", "ipr-run.txt")
                                       if n.encode("utf-16-be") in iso)
                return '{"started":true,"task":"\\\\IntunePackager\\\\Test"}'
            if "logs.zip" in script:  # base64 parts of the logs
                zip_path = re.search(r"\$zip = '([^']+)'", script).group(1)
                self.guest_files[f"{zip_path}.b64.0"] = base64.b64encode(_zip_bytes()).decode()
                return '{"parts":1}'
            return "{}"
        if "-Action status" in text:
            self.status_calls += 1
            if self.mode == "reboot" and self.status_calls in (2, 3):
                return None  # the guest agent is away while Windows restarts
            if self.status_calls == 1:
                return json.dumps({"state": "running", "progress": ["Running the install as SYSTEM (timeout 60 min): x"], "next": 1})
            run_dir = args[args.index("-RunDir") + 1]
            self.guest_files[f"{run_dir}\\result.json"] = "\ufeff" + json.dumps({
                "passed": self.mode != "fail", "os": "Windows 11 Enterprise 24H2", "computer": "IPR-PVE",
                "issues": [] if self.mode != "fail" else ["The install ended with exit code 1603 (failed)."],
                "context": "system", "install": {"command": "x", "exit_code": 0, "interpreted": "success", "duration_s": 2}})
            return json.dumps({"state": "done", "progress": ["Test passed"], "next": 2})
        if "-Action screenshot" in text:
            return json.dumps({"ok": True, "file": "C:\\x\\screen.png", "png_base64": base64.b64encode(PNG).decode()})
        if "-Action abort" in text:
            return '{"aborted":true}'
        return "{}"
