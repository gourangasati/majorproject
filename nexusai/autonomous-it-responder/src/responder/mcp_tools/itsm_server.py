"""ITSM MCP server (FastMCP, stdio) backed by SQLite.

Run standalone:  python -m responder.mcp_tools.itsm_server
"""

from __future__ import annotations

import asyncio
import sys
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import aiosqlite
from mcp.server.fastmcp import FastMCP

from responder.config import get_settings
from responder.observability import configure_logging, get_logger

log = get_logger("mcp.itsm")
mcp = FastMCP("itsm")

_SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS tickets (
    id              TEXT PRIMARY KEY,
    correlation_id  TEXT UNIQUE,
    title           TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    category        TEXT,
    severity        TEXT,
    status          TEXT NOT NULL,
    affected_user   TEXT,
    affected_host   TEXT,
    source          TEXT,
    assignee        TEXT,
    resolution_code TEXT,
    resolution_note TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    closed_at       TEXT
);
CREATE INDEX IF NOT EXISTS ix_tickets_user ON tickets(affected_user, status);
CREATE INDEX IF NOT EXISTS ix_tickets_host ON tickets(affected_host, status);
CREATE TABLE IF NOT EXISTS ticket_notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id  TEXT NOT NULL REFERENCES tickets(id),
    author     TEXT NOT NULL,
    note       TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS escalations (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id  TEXT NOT NULL REFERENCES tickets(id),
    queue      TEXT NOT NULL,
    priority   TEXT NOT NULL,
    reason     TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

# Historical, already-resolved tickets so JIT context has realistic history to retrieve.
_SEED: list[dict[str, Any]] = [
    {"title": "Account locked after password rotation", "category": "IAM_ACCESS", "severity": "P3",
     "affected_user": "jdoe", "affected_host": "WKS-FIN-0042", "resolution_code": "AUTO_RESOLVED_UNLOCK",
     "resolution_note": "Stale credential in Outlook mobile; account unlocked, user updated phone.", "days_ago": 41},
    {"title": "Repeated lockouts from mapped drive", "category": "IAM_ACCESS", "severity": "P3",
     "affected_user": "jdoe", "affected_host": "WKS-FIN-0042", "resolution_code": "RESOLVED_MANUAL",
     "resolution_note": "Removed cached credential for \\\\fs01\\finance; unlocked.", "days_ago": 18},
    {"title": "MFA device replaced", "category": "IAM_ACCESS", "severity": "P4",
     "affected_user": "asmith", "affected_host": "LAP-ENG-0107", "resolution_code": "RESOLVED_MANUAL",
     "resolution_note": "Identity verified via manager callback; MFA re-enrolled.", "days_ago": 9},
    {"title": "Brute force from 203.0.113.50 against VPN", "category": "ENDPOINT_SECURITY", "severity": "P2",
     "affected_user": "asmith", "affected_host": "vpn-gw-01", "resolution_code": "AUTO_RESOLVED_BLOCK",
     "resolution_note": "External IP blocked at perimeter for 24h; no successful login.", "days_ago": 27},
    {"title": "Impossible travel for executive account", "category": "ENDPOINT_SECURITY", "severity": "P1",
     "affected_user": "ceo.office", "affected_host": "LAP-EXE-0001", "resolution_code": "ESCALATED_RESOLVED",
     "resolution_note": "SOC lead revoked sessions after phone verification; travel was legitimate VPN.",
     "days_ago": 60},
    {"title": "inventory-api OOMKilled", "category": "INFRA_OUTAGE", "severity": "P3",
     "affected_user": None, "affected_host": "k8s-node-07", "resolution_code": "AUTO_RESOLVED_RESTART",
     "resolution_note": "Rolling restart; memory limit raised from 512Mi to 1Gi in follow-up.", "days_ago": 12},
]

_db: aiosqlite.Connection | None = None
_db_lock = asyncio.Lock()


def _now() -> str:
    return datetime.now(UTC).isoformat()


async def _conn() -> aiosqlite.Connection:
    global _db
    async with _db_lock:
        if _db is None:
            settings = get_settings()
            settings.itsm_db_path.parent.mkdir(parents=True, exist_ok=True)
            db = await aiosqlite.connect(settings.itsm_db_path, timeout=15)
            db.row_factory = aiosqlite.Row
            await db.executescript(_SCHEMA)
            await _seed(db)
            _db = db
    return _db


async def _seed(db: aiosqlite.Connection) -> None:
    async with db.execute("SELECT COUNT(*) FROM tickets") as cur:
        (count,) = await cur.fetchone()
    if count:
        return
    for idx, item in enumerate(_SEED, start=1):
        created = (datetime.now(UTC) - timedelta(days=item["days_ago"])).isoformat()
        closed = (datetime.now(UTC) - timedelta(days=item["days_ago"], hours=-2)).isoformat()
        await db.execute(
            """INSERT INTO tickets (id, correlation_id, title, description, category, severity, status,
                   affected_user, affected_host, source, assignee, resolution_code, resolution_note,
                   created_at, updated_at, closed_at)
               VALUES (?, ?, ?, '', ?, ?, 'RESOLVED', ?, ?, 'seed', 'service-desk', ?, ?, ?, ?, ?)""",
            (f"INC{idx:07d}", f"seed-{idx}", item["title"], item["category"], item["severity"],
             item["affected_user"], item["affected_host"], item["resolution_code"],
             item["resolution_note"], created, closed, closed),
        )
    await db.commit()


async def _fetch(db: aiosqlite.Connection, ticket_id: str) -> dict[str, Any]:
    async with db.execute(
        "SELECT * FROM tickets WHERE id = ? OR correlation_id = ?", (ticket_id, ticket_id)
    ) as cur:
        row = await cur.fetchone()
    if row is None:
        raise ValueError(f"ticket {ticket_id!r} not found")
    ticket = dict(row)
    async with db.execute(
        "SELECT author, note, created_at FROM ticket_notes WHERE ticket_id = ? ORDER BY id", (ticket["id"],)
    ) as cur:
        ticket["notes"] = [dict(r) for r in await cur.fetchall()]
    async with db.execute(
        "SELECT queue, priority, reason, created_at FROM escalations WHERE ticket_id = ? ORDER BY id",
        (ticket["id"],),
    ) as cur:
        ticket["escalations"] = [dict(r) for r in await cur.fetchall()]
    return ticket


async def _add_note(db: aiosqlite.Connection, ticket_id: str, author: str, note: str) -> None:
    await db.execute(
        "INSERT INTO ticket_notes (ticket_id, author, note, created_at) VALUES (?, ?, ?, ?)",
        (ticket_id, author, note[:8000], _now()),
    )


# =============================================================================
# Tools
# =============================================================================
@mcp.tool()
async def create_ticket(
    correlation_id: str,
    title: str,
    description: str = "",
    category: str | None = None,
    severity: str | None = None,
    affected_user: str | None = None,
    affected_host: str | None = None,
    source: str = "alert",
) -> dict[str, Any]:
    """Create an incident ticket. Idempotent on correlation_id (returns the existing ticket)."""
    db = await _conn()
    async with _db_lock:
        async with db.execute("SELECT id FROM tickets WHERE correlation_id = ?", (correlation_id,)) as cur:
            existing = await cur.fetchone()
        if existing:
            return await _fetch(db, existing["id"])
        now = _now()
        # The id is derived inside the INSERT itself: SQLite holds the write lock for the whole
        # statement, so pooled server processes sharing this file can never mint the same id.
        await db.execute(
            """INSERT OR IGNORE INTO tickets (id, correlation_id, title, description, category, severity,
                   status, affected_user, affected_host, source, assignee, created_at, updated_at)
               SELECT 'INC' || printf('%07d', COUNT(*) + 1), ?, ?, ?, ?, ?, 'NEW', ?, ?, ?,
                      'autonomous-responder', ?, ?
                 FROM tickets""",
            (correlation_id, title[:500], description[:20000], category, severity,
             affected_user, affected_host, source, now, now),
        )
        await db.commit()
    ticket = await _fetch(db, correlation_id)
    log.info("ticket_created", ticket_id=ticket["id"], correlation_id=correlation_id)
    return ticket


@mcp.tool()
async def get_ticket(ticket_id: str) -> dict[str, Any]:
    """Fetch a ticket (by ticket id or correlation id) including notes and escalations."""
    return await _fetch(await _conn(), ticket_id)


@mcp.tool()
async def get_ticket_history(
    affected_user: str | None = None,
    affected_host: str | None = None,
    limit: int = 5,
    exclude_ticket_id: str | None = None,
) -> dict[str, Any]:
    """Return the most recent resolved tickets for a user and/or host (newest first)."""
    if not affected_user and not affected_host:
        return {"tickets": []}
    limit = max(0, min(limit, 50))
    db = await _conn()
    async with db.execute(
        """SELECT id, title, category, severity, affected_user, affected_host, resolution_code,
                  resolution_note, closed_at
             FROM tickets
            WHERE status = 'RESOLVED'
              AND (affected_user = ? OR affected_host = ?)
              AND id != COALESCE(?, '')
            ORDER BY closed_at DESC
            LIMIT ?""",
        (affected_user, affected_host, exclude_ticket_id, limit),
    ) as cur:
        rows = [dict(r) for r in await cur.fetchall()]
    return {"tickets": rows}


@mcp.tool()
async def update_ticket(
    ticket_id: str,
    note: str,
    status: Literal["NEW", "IN_PROGRESS"] | None = None,
    category: str | None = None,
    severity: str | None = None,
    author: str = "autonomous-responder",
) -> dict[str, Any]:
    """Append a work note and optionally update status / category / severity of an open ticket."""
    db = await _conn()
    async with _db_lock:
        ticket = await _fetch(db, ticket_id)
        if ticket["closed_at"]:
            raise ValueError(f"ticket {ticket['id']} is closed")
        await db.execute(
            """UPDATE tickets SET status = COALESCE(?, status), category = COALESCE(?, category),
                   severity = COALESCE(?, severity), updated_at = ? WHERE id = ?""",
            (status, category, severity, _now(), ticket["id"]),
        )
        await _add_note(db, ticket["id"], author, note)
        await db.commit()
    return await _fetch(db, ticket["id"])


@mcp.tool()
async def close_ticket(
    ticket_id: str,
    resolution_code: str,
    resolution_note: str,
    status: Literal["RESOLVED", "REJECTED"] = "RESOLVED",
) -> dict[str, Any]:
    """Close a ticket as RESOLVED (remediated) or REJECTED (refused for automation)."""
    db = await _conn()
    async with _db_lock:
        ticket = await _fetch(db, ticket_id)
        if ticket["closed_at"]:
            return ticket
        now = _now()
        await db.execute(
            """UPDATE tickets SET status = ?, resolution_code = ?, resolution_note = ?,
                   updated_at = ?, closed_at = ? WHERE id = ?""",
            (status, resolution_code, resolution_note[:8000], now, now, ticket["id"]),
        )
        await _add_note(db, ticket["id"], "autonomous-responder", f"Closed ({status}): {resolution_note}")
        await db.commit()
    log.info("ticket_closed", ticket_id=ticket["id"], status=status, code=resolution_code)
    return await _fetch(db, ticket["id"])


@mcp.tool()
async def escalate_to_human(
    ticket_id: str,
    reason: str,
    queue: str = "soc-tier2",
    priority: Literal["P1", "P2", "P3", "P4"] = "P2",
) -> dict[str, Any]:
    """Hand a ticket to a human queue (HITL). The ticket stays open with status ESCALATED."""
    db = await _conn()
    async with _db_lock:
        ticket = await _fetch(db, ticket_id)
        now = _now()
        await db.execute(
            "INSERT INTO escalations (ticket_id, queue, priority, reason, created_at) VALUES (?, ?, ?, ?, ?)",
            (ticket["id"], queue, priority, reason[:4000], now),
        )
        await db.execute(
            "UPDATE tickets SET status = 'ESCALATED', assignee = ?, updated_at = ? WHERE id = ?",
            (queue, now, ticket["id"]),
        )
        await _add_note(db, ticket["id"], "autonomous-responder", f"Escalated to {queue}: {reason}")
        await db.commit()
    log.info("ticket_escalated", ticket_id=ticket["id"], queue=queue, priority=priority)
    return await _fetch(db, ticket["id"])


def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level, stream=sys.stderr)
    log.info("itsm_mcp_starting", db=str(settings.itsm_db_path))
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()

