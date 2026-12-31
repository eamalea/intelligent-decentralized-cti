"""Base applicative hors chaîne (SQLite) : rapports et journal d'audit."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id TEXT UNIQUE,
    fingerprint TEXT NOT NULL UNIQUE,
    document TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    organization TEXT NOT NULL,
    action TEXT NOT NULL,
    report_id TEXT,
    details TEXT NOT NULL
);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Storage:
    def __init__(self, path: Path | str) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.executescript(SCHEMA)

    def close(self) -> None:
        self._db.close()

    def find_by_fingerprint(self, fingerprint: str) -> str | None:
        with self._lock:
            row = self._db.execute("SELECT report_id FROM reports WHERE fingerprint = ?", (fingerprint,)).fetchone()
        return row[0] if row else None

    def insert(self, fingerprint: str, document: dict) -> dict:
        """Attribue l'identifiant CTI-001, CTI-002... et enregistre le rapport."""
        with self._lock, self._db:
            cur = self._db.execute("INSERT INTO reports (fingerprint, document) VALUES (?, '{}')", (fingerprint,))
            document = {**document, "report_id": f"CTI-{cur.lastrowid:03d}"}
            self._db.execute("UPDATE reports SET report_id = ?, document = ? WHERE seq = ?",
                             (document["report_id"], json.dumps(document, ensure_ascii=False), cur.lastrowid))
        return document

    def save(self, document: dict) -> None:
        with self._lock, self._db:
            self._db.execute("UPDATE reports SET document = ? WHERE report_id = ?",
                             (json.dumps(document, ensure_ascii=False), document["report_id"]))

    def get(self, report_id: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT document FROM reports WHERE report_id = ?", (report_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def all(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT document FROM reports ORDER BY seq").fetchall()
        return [json.loads(r[0]) for r in rows]

    def log(self, organization: str, action: str, report_id: str | None = None, **details: object) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT INTO audit_log (at, organization, action, report_id, details) VALUES (?,?,?,?,?)",
                             (now(), organization, action, report_id, json.dumps(details, ensure_ascii=False)))

    def audit(self, report_id: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT at, organization, action, details FROM audit_log WHERE report_id = ? "
                                    "ORDER BY id", (report_id,)).fetchall()
        return [{"at": a, "organization": o, "action": c, "details": json.loads(d)} for a, o, c, d in rows]
