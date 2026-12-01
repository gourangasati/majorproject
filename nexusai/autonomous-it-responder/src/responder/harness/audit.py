"""Immutable, tamper-evident SQLite audit log.

* UPDATE / DELETE are rejected by triggers (append-only at the storage layer).
* Every row carries ``entry_hash = sha256(prev_hash || canonical_row)``, forming a hash
  chain; :meth:`AuditLogger.verify_chain` detects any out-of-band modification.
* Arguments are secret-masked before they are persisted.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite

from responder.guardrails.redactor import sanitize_args
from responder.schemas import AuditEntry

_GENESIS = "0" * 64
_SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS audit_log (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                TEXT NOT NULL,
    correlation_id    TEXT NOT NULL,
    agent             TEXT NOT NULL,
    event             TEXT NOT NULL,
    tool_name         TEXT,
    sanitized_args    TEXT NOT NULL,
    guardrail_verdict TEXT,
    retries           INTEGER NOT NULL DEFAULT 0,
    latency_ms        REAL NOT NULL DEFAULT 0,
    outcome           TEXT NOT NULL,
    detail            TEXT,
    prev_hash         TEXT NOT NULL,
    entry_hash        TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS ix_audit_cid ON audit_log(correlation_id, id);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""
_HASHED_FIELDS = ("ts", "correlation_id", "agent", "event", "tool_name", "sanitized_args",
                  "guardrail_verdict", "retries", "latency_ms", "outcome", "detail")


def _hash(prev_hash: str, row: dict[str, Any]) -> str:
    canonical = json.dumps({k: row[k] for k in _HASHED_FIELDS}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev_hash + canonical).encode()).hexdigest()


class AuditLogger:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._db: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()
        self._last_hash = _GENESIS

    async def start(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._db = await aiosqlite.connect(self._path)
        self._db.row_factory = aiosqlite.Row
        await self._db.executescript(_SCHEMA)
        async with self._db.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1") as cur:
            row = await cur.fetchone()
        self._last_hash = row["entry_hash"] if row else _GENESIS

    async def stop(self) -> None:
        if self._db is not None:
            await self._db.close()
            self._db = None

    async def record(
        self,
        *,
        correlation_id: str,
        agent: str,
        event: str,
        outcome: str,
        tool_name: str | None = None,
        arguments: dict[str, Any] | None = None,
        guardrail_verdict: str | None = None,
        retries: int = 0,
        latency_ms: float = 0.0,
        detail: str | None = None,
    ) -> str:
        assert self._db is not None, "AuditLogger.start() not called"
        row: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "correlation_id": correlation_id,
            "agent": agent,
            "event": event,
            "tool_name": tool_name,
            "sanitized_args": json.dumps(sanitize_args(arguments or {}), sort_keys=True, default=str),
            "guardrail_verdict": guardrail_verdict,
            "retries": int(retries),
            "latency_ms": float(round(latency_ms, 2)),
            "outcome": outcome,
            "detail": (detail or "")[:4000] or None,
        }
        async with self._lock:
            row["prev_hash"] = self._last_hash
            row["entry_hash"] = _hash(self._last_hash, row)
            await self._db.execute(
                f"INSERT INTO audit_log ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                tuple(row.values()),
            )
            await self._db.commit()
            self._last_hash = row["entry_hash"]
        return row["entry_hash"]

    async def for_correlation(self, correlation_id: str) -> list[AuditEntry]:
        assert self._db is not None
        async with self._db.execute(
            "SELECT * FROM audit_log WHERE correlation_id = ? ORDER BY id", (correlation_id,)
        ) as cur:
            rows = await cur.fetchall()
        return [
            AuditEntry(
                id=r["id"], ts=datetime.fromisoformat(r["ts"]), correlation_id=r["correlation_id"],
                agent=r["agent"], event=r["event"], tool_name=r["tool_name"],
                sanitized_args=json.loads(r["sanitized_args"]), guardrail_verdict=r["guardrail_verdict"],
                retries=r["retries"], latency_ms=r["latency_ms"], outcome=r["outcome"],
                detail=r["detail"], entry_hash=r["entry_hash"],
            )
            for r in rows
        ]

    async def verify_chain(self) -> tuple[bool, int | None]:
        """Return (ok, first_bad_id)."""
        assert self._db is not None
        prev = _GENESIS
        async with self._db.execute("SELECT * FROM audit_log ORDER BY id") as cur:
            async for r in cur:
                row = dict(r)
                if row["prev_hash"] != prev or _hash(prev, row) != row["entry_hash"]:
                    return False, row["id"]
                prev = row["entry_hash"]
        return True, None
