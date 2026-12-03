#!/usr/bin/env python3
"""Stand-in for qemu-system-x86_64, qemu-img and xorriso in the VM host tests.

Called through small wrapper scripts as "fake_qemu.py TOOL ARGS". As QEMU it serves QMP and a QEMU guest agent that behaves like Windows running the test harness.
Behaviour switches come from FAKE_QEMU_MODE: "ok" (default), "noboot" (no guest agent), "fail" (no result),
"reboot" (Windows restarts during the test: the guest agent is away for two polls).
"""
import base64
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

MODE = os.environ.get("FAKE_QEMU_MODE", "ok")
RUNNING_POLLS = int(os.environ.get("FAKE_QEMU_RUNNING_POLLS", "1"))
PNG = b"\x89PNG\r\n\x1a\nfake"


class Down(Exception):
    pass


def qemu_img(args):
    # create -q -f qcow2 -F qcow2 -b BASE OVERLAY | convert -p -O qcow2 SRC DST
    Path(args[-1]).write_bytes(b"QFI\xfb" + json.dumps({"cmd": args[0], "src": args[-2]}).encode())


def xorriso(args):
    out = Path(args[args.index("-o") + 1])
    src = Path(args[-1])
    files = {p.name: base64.b64encode(p.read_bytes()).decode() for p in src.iterdir()}
    out.write_text(json.dumps({"label": args[args.index("-V") + 1], "files": files}))


def opt(args, flag, prefix=""):
    return [args[i + 1] for i, a in enumerate(args[:-1]) if a == flag and args[i + 1].startswith(prefix)]


def serve(path, handler):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(4)

    def loop():
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=handler, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def lines(conn):
    buf = b""
    while True:
        chunk = conn.recv(65536)
        if not chunk:
            return
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if line.strip():
                yield json.loads(line)


def qemu(args):
    qmp_path = opt(args, "-qmp")[0].split(",")[0][len("unix:"):]
    qga_path = [a for a in opt(args, "-chardev") if a.startswith("socket,id=qga0")][0].split("path=")[1].split(",")[0]
    iso = [a for a in opt(args, "-drive") if "id=cd0" in a][0].split("file=")[1].split(",")[0]
    cd = json.loads(Path(iso).read_text())
    log = Path(os.environ["FAKE_QEMU_LOG"])
    log.write_text(json.dumps({"args": args, "cd_files": sorted(cd["files"]), "label": cd["label"]}))
    done = threading.Event()
    state = {"status_calls": 0, "exec": {}, "files": {}}
    guest_files = {
        "result.json": ("﻿" + json.dumps({"passed": True, "os": "Windows 11 24H2", "computer": "IPR-VM", "issues": [],
                                                "install": {"command": "x", "exit_code": 0, "interpreted": "success",
                                                            "duration_s": 3}})).encode("utf-8"),
        "logs.zip": b"PK\x05\x06" + b"\x00" * 18,  # empty zip
    }
    if os.environ.get("FAKE_QEMU_RESULT"):  # a result.json to hand back instead of the default one
        guest_files["result.json"] = Path(os.environ["FAKE_QEMU_RESULT"]).read_bytes()

    def qmp(conn):
        conn.sendall(b'{"QMP": {"version": {}, "capabilities": []}}\n')
        for msg in lines(conn):
            cmd = msg["execute"]
            if cmd == "screendump":
                Path(msg["arguments"]["filename"]).write_bytes(PNG)
            conn.sendall(b'{"return": {}}\n')
            if cmd == "quit":
                done.set()
                return

    def run_exec(path, arg):
        text = " ".join(arg)
        if "-EncodedCommand" in arg:
            script = base64.b64decode(arg[arg.index("-EncodedCommand") + 1]).decode("utf-16-le")
            assert "ipr-run.txt" in script and "Invoke-PackageTest.ps1" in script
            return '{"started":true,"task":"x"}'
        if "-Action status" in text:
            state["status_calls"] += 1
            if state["status_calls"] == 1:
                return json.dumps({"state": "running", "progress": ["Running the install as SYSTEM (timeout 60 min): x"], "next": 1})
            if state["status_calls"] <= RUNNING_POLLS:  # the install takes a while (live view tests)
                return json.dumps({"state": "running", "progress": [], "next": 1})
            if MODE == "reboot" and state["status_calls"] == 2:
                return json.dumps({"state": "rebooting", "progress": ["Restarting Windows (exit code 3010 = softReboot)"], "next": 2})
            if MODE == "reboot" and state["status_calls"] in (3, 4):
                raise Down("guest agent not available")  # Windows is restarting
            return json.dumps({"state": "failed" if MODE == "fail" else "done", "progress": ["Test passed"], "next": 3})
        return "{}"

    def qga(conn):
        for msg in lines(conn):
            cmd, a = msg["execute"], msg.get("arguments") or {}
            if cmd == "guest-sync-delimited":
                conn.sendall(b"\xff" + json.dumps({"return": a["id"]}).encode() + b"\n")
                continue
            ret = {}
            if cmd == "guest-get-osinfo":
                ret = {"pretty-name": "Windows 11 Enterprise Evaluation", "kernel-release": "26100"}
            elif cmd == "guest-exec":
                try:
                    out = run_exec(a["path"], a["arg"])
                except Down as exc:
                    conn.sendall(json.dumps({"error": {"class": "GenericError", "desc": str(exc)}}).encode() + b"\n")
                    continue
                pid = len(state["exec"]) + 100
                state["exec"][pid] = out
                ret = {"pid": pid}
            elif cmd == "guest-exec-status":
                ret = {"exited": True, "exitcode": 0, "out-data": base64.b64encode(state["exec"][a["pid"]].encode()).decode()}
            elif cmd == "guest-file-open":
                name = a["path"].rsplit("\\", 1)[-1]
                if name not in guest_files or (MODE == "fail" and name == "result.json"):
                    conn.sendall(json.dumps({"error": {"class": "GenericError", "desc": "not found"}}).encode() + b"\n")
                    continue
                state["files"][7] = guest_files[name]
                ret = 7
            elif cmd == "guest-file-read":
                data = state["files"].pop(a["handle"], b"")
                ret = {"count": len(data), "buf-b64": base64.b64encode(data).decode(), "eof": True}
            conn.sendall(json.dumps({"return": ret}).encode() + b"\n")

    serve(qmp_path, qmp)
    if MODE != "noboot":
        serve(qga_path, qga)
    done.wait(120)


if __name__ == "__main__":
    name, argv = sys.argv[1], sys.argv[2:]  # wrapper scripts pass the tool name first
    if name == "qemu-img":
        qemu_img(argv)
    elif name == "xorriso":
        xorriso(argv)
    else:
        qemu(argv)
