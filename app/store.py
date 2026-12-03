"""Persistent settings: test runners in SQLite, secrets encrypted with Fernet."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

log = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS runners (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    name TEXT NOT NULL,
    config TEXT NOT NULL DEFAULT '{}',
    secrets BLOB,
    public_key TEXT,
    host_keys TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT '{}',
    created REAL NOT NULL,
    updated REAL NOT NULL
);
"""


def load_fernet(secret_key: str | None, data_dir: Path) -> Fernet:
    """Fernet from SECRET_KEY, or from a key file that is created on first use."""
    if secret_key:
        return Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret_key.encode()).digest()))
    key_file = data_dir / "secret.key"
    if not key_file.exists():
        data_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(Fernet.generate_key())
        log.warning("SECRET_KEY is not set: created %s. Back it up with the data volume, "
                    "or set SECRET_KEY so runner secrets survive a lost key file.", key_file)
    return Fernet(key_file.read_bytes().strip())


class Store:
    def __init__(self, path: Path, fernet: Fernet):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.fernet = fernet
        self._lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self._lock:
            self.db.executescript(SCHEMA)

    # ---------------------------------------------------------------- crypto
    def _encrypt(self, data: dict) -> bytes:
        return self.fernet.encrypt(json.dumps(data).encode())

    def _decrypt(self, blob: bytes | None) -> dict:
        if not blob:
            return {}
        try:
            return json.loads(self.fernet.decrypt(blob))
        except InvalidToken:
            log.error("cannot decrypt runner secrets: SECRET_KEY or secret.key changed")
            return {}

    # --------------------------------------------------------------- runners
    def _row(self, row: sqlite3.Row | None, with_secrets: bool = False) -> dict | None:
        if row is None:
            return None
        r = {
            "id": row["id"], "type": row["type"], "name": row["name"],
            "config": json.loads(row["config"]), "public_key": row["public_key"],
            "host_keys": json.loads(row["host_keys"]), "status": json.loads(row["status"]),
            "created": row["created"], "updated": row["updated"],
        }
        if with_secrets:
            r["secrets"] = self._decrypt(row["secrets"])
        return r

    def list_runners(self) -> list[dict]:
        with self._lock:
            rows = self.db.execute("SELECT * FROM runners ORDER BY name COLLATE NOCASE").fetchall()
        return [self._row(r) for r in rows]

    def get_runner(self, runner_id: str, with_secrets: bool = False) -> dict | None:
        with self._lock:
            row = self.db.execute("SELECT * FROM runners WHERE id = ?", (runner_id,)).fetchone()
        return self._row(row, with_secrets)

    def create_runner(self, type_: str, name: str, config: dict, secrets: dict, public_key: str | None) -> dict:
        now = time.time()
        rid = uuid.uuid4().hex[:12]
        with self._lock, self.db:
            self.db.execute(
                "INSERT INTO runners (id, type, name, config, secrets, public_key, created, updated) VALUES (?,?,?,?,?,?,?,?)",
                (rid, type_, name, json.dumps(config), self._encrypt(secrets), public_key, now, now))
        return self.get_runner(rid)

    def update_runner(self, runner_id: str, *, name: str | None = None, config: dict | None = None,
                      secrets: dict | None = None, host_keys: dict | None = None, status: dict | None = None) -> dict | None:
        sets, args = ["updated = ?"], [time.time()]
        if name is not None:
            sets.append("name = ?"); args.append(name)
        if config is not None:
            sets.append("config = ?"); args.append(json.dumps(config))
        if secrets is not None:
            sets.append("secrets = ?"); args.append(self._encrypt(secrets))
        if host_keys is not None:
            sets.append("host_keys = ?"); args.append(json.dumps(host_keys))
        if status is not None:
            sets.append("status = ?"); args.append(json.dumps(status))
        args.append(runner_id)
        with self._lock, self.db:
            self.db.execute(f"UPDATE runners SET {', '.join(sets)} WHERE id = ?", args)
        return self.get_runner(runner_id)

    def delete_runner(self, runner_id: str) -> bool:
        with self._lock, self.db:
            return self.db.execute("DELETE FROM runners WHERE id = ?", (runner_id,)).rowcount > 0
