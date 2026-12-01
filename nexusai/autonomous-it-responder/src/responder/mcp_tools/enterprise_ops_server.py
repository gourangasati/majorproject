"""Enterprise Operations MCP server (FastMCP, stdio).

Stateful mocks of directory, IdP, firewall and orchestration APIs persisted in SQLite, with
configurable transient-fault injection (``OPS_FAULT_INJECTION=tool:n``) and simulated latency.

Run standalone:  python -m responder.mcp_tools.enterprise_ops_server
"""

from __future__ import annotations

import asyncio
import ipaddress
import random
import secrets
import sys
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import aiosqlite
from mcp.server.fastmcp import FastMCP

from responder.config import get_settings
from responder.observability import configure_logging, get_logger

log = get_logger("mcp.ops")
mcp = FastMCP("enterprise-ops")

LogSource = Literal["auth", "idp", "firewall", "app", "edr"]
_LEVELS = ("TRACE", "DEBUG", "INFO", "WARN", "ERROR", "CRITICAL")

_SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS accounts (
    username        TEXT PRIMARY KEY,
    tier            TEXT NOT NULL,
    department      TEXT NOT NULL,
    locked          INTEGER NOT NULL DEFAULT 0,
    lockouts_30d    INTEGER NOT NULL DEFAULT 0,
    mfa_enrolled    INTEGER NOT NULL DEFAULT 1,
    last_unlocked_at TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,
    username    TEXT NOT NULL,
    source_ip   TEXT NOT NULL,
    active      INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    revoked_at  TEXT
);
CREATE TABLE IF NOT EXISTS blocked_ips (
    network     TEXT PRIMARY KEY,
    reason      TEXT NOT NULL,
    blocked_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS services (
    name             TEXT PRIMARY KEY,
    status           TEXT NOT NULL,
    restarts         INTEGER NOT NULL DEFAULT 0,
    last_restart_at  TEXT
);
CREATE TABLE IF NOT EXISTS fault_counters (
    tool    TEXT NOT NULL,
    target  TEXT NOT NULL,
    calls   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tool, target)
);
"""

_SEED_ACCOUNTS = [
    ("admin", "admin", "IT"),
    ("root", "admin", "IT"),
    ("ceo.office", "vip", "Executive"),
    ("cfo.office", "vip", "Executive"),
    ("svc-backup", "service", "IT"),
    ("jdoe", "standard", "Finance"),
    ("asmith", "standard", "Engineering"),
]

_db: aiosqlite.Connection | None = None
_lock = asyncio.Lock()


def _now() -> datetime:
    return datetime.now(UTC)


async def _conn() -> aiosqlite.Connection:
    global _db
    async with _lock:
        if _db is None:
            settings = get_settings()
            settings.ops_db_path.parent.mkdir(parents=True, exist_ok=True)
            db = await aiosqlite.connect(settings.ops_db_path, timeout=15)
            db.row_factory = aiosqlite.Row
            await db.executescript(_SCHEMA)
            await db.executemany(
                "INSERT OR IGNORE INTO accounts (username, tier, department) VALUES (?, ?, ?)", _SEED_ACCOUNTS
            )
            await db.commit()
            _db = db
    return _db


def _infer_tier(username: str) -> str:
    settings = get_settings()
    name = username.lower()
    if name.startswith("svc-"):
        return "service"
    if name.startswith("vip-") or name in {"ceo.office", "cfo.office"}:
        return "vip"
    if name in settings.privileged_user_set or any(
        name.startswith(m) or name.endswith(m) for m in settings.privileged_marker_list
    ):
        return "admin"
    return "standard"


async def _account(db: aiosqlite.Connection, username: str) -> dict[str, Any]:
    """Directory lookup; unknown users are provisioned on first sight (mock directory sync)."""
    async with db.execute("SELECT * FROM accounts WHERE username = ?", (username,)) as cur:
        row = await cur.fetchone()
    if row is None:
        await db.execute(
            "INSERT INTO accounts (username, tier, department, locked, lockouts_30d) VALUES (?, ?, ?, 1, 1)",
            (username, _infer_tier(username), "General"),
        )
        await db.commit()
        async with db.execute("SELECT * FROM accounts WHERE username = ?", (username,)) as cur:
            row = await cur.fetchone()
    return dict(row)


async def _ensure_sessions(db: aiosqlite.Connection, username: str) -> None:
    async with db.execute("SELECT COUNT(*) FROM sessions WHERE username = ?", (username,)) as cur:
        (count,) = await cur.fetchone()
    if count:
        return
    rng = random.Random(f"sessions:{username}")
    for src in ("10.20.4.17", f"198.51.100.{rng.randint(2, 250)}"):
        await db.execute(
            "INSERT INTO sessions (id, username, source_ip, active, created_at) VALUES (?, ?, ?, 1, ?)",
            (f"sess_{secrets.token_hex(8)}", username, src, (_now() - timedelta(hours=2)).isoformat()),
        )
    await db.commit()


async def _simulate_io(tool: str, target: str) -> None:
    """Apply simulated latency and fault injection. Raises a TRANSIENT error when scheduled."""
    settings = get_settings()
    if settings.ops_simulated_latency_ms:
        await asyncio.sleep(settings.ops_simulated_latency_ms / 1000)
    budget = settings.fault_injection_plan.get(tool, 0)
    if budget <= 0:
        return
    db = await _conn()
    async with _lock:
        await db.execute(
            """INSERT INTO fault_counters (tool, target, calls) VALUES (?, ?, 1)
               ON CONFLICT(tool, target) DO UPDATE SET calls = calls + 1""",
            (tool, target.lower()),
        )
        await db.commit()
        async with db.execute(
            "SELECT calls FROM fault_counters WHERE tool = ? AND target = ?", (tool, target.lower())
        ) as cur:
            (calls,) = await cur.fetchone()
    if calls <= budget:
        log.warning("fault_injected", tool=tool, target=target, call=calls, budget=budget)
        raise RuntimeError(
            f"TRANSIENT: upstream API returned 503 Service Unavailable "
            f"(simulated fault {calls}/{budget} for {tool})"
        )


# =============================================================================
# Synthetic log generation (deterministic per source/target)
# =============================================================================
def _ts(base: datetime, offset_s: float) -> str:
    return (base + timedelta(seconds=offset_s)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _auth_logs(rng: random.Random, user: str, account: dict[str, Any], base: datetime) -> list[str]:
    lines: list[str] = []
    host, ip = "WKS-FIN-0042", "10.20.4.17"
    for i in range(60):
        t = i * 12.5
        lines.append(f"{_ts(base, t)} DEBUG [krb5kdc:{rng.randint(1000, 9999)}] AS-REQ {user}@CORP.LOCAL "
                     f"from {ip} etype=18 nonce=0x{rng.getrandbits(32):08x}")
        lines.append(f"{_ts(base, t + 0.2)} INFO  [ldap] BIND attempt dn=uid={user},ou=people,dc=corp src={ip}")
        lines.append(f"{_ts(base, t + 0.4)} WARN  [auth] AUTH_FAILURE user={user} reason=bad_password "
                     f"src_host={host} src_ip={ip} client=MSOutlook/16.0")
    if account["locked"]:
        lines.append(f"{_ts(base, 760)} ERROR [auth] ACCOUNT_LOCKED user={user} threshold=10 window=15m "
                     f"src_host={host}")
    else:
        lines.append(f"{_ts(base, 760)} INFO  [auth] ACCOUNT_UNLOCKED user={user} by=autonomous-responder")
    lines.append(f"{_ts(base, 761)} INFO  [geo] all failures from single registered device {host}; "
                 f"no successful login from new ASN in window")
    return lines


def _idp_logs(rng: random.Random, user: str, base: datetime) -> list[str]:
    token = "eyJhbGciOiJSUzI1NiJ9." + secrets.token_urlsafe(24) + "." + secrets.token_urlsafe(16)
    lines = [
        f"{_ts(base, 0)} INFO  [idp] LOGIN_SUCCESS user={user} src_ip=10.20.4.17 geo=Frankfurt,DE mfa=push",
        f"{_ts(base, 1)} DEBUG [idp] issued Authorization: Bearer {token}",
    ]
    for i in range(25):
        lines.append(f"{_ts(base, 300 + i)} WARN  [idp] TOKEN_REUSE user={user} src_ip=198.51.100.23 "
                     f"geo=Lagos,NG asn=AS64500 ua=python-requests/2.31")
    lines.append(f"{_ts(base, 330)} CRITICAL [idp] IMPOSSIBLE_TRAVEL user={user} from=Frankfurt,DE "
                 f"to=Lagos,NG delta=5m velocity=4800km/h session_active=true")
    return lines


def _firewall_logs(rng: random.Random, target: str, base: datetime) -> list[str]:
    ip = target or "203.0.113.50"
    lines = [
        f"{_ts(base, i * 0.5)} WARN  [pf] DENY tcp src={ip}:{rng.randint(1024, 65535)} dst=10.0.0.5:443 "
        f"rule=geo-block hits=1"
        for i in range(120)
    ]
    lines.append(f"{_ts(base, 70)} ERROR [ids] SIGNATURE ET-SCAN-SSH-BRUTE src={ip} count=842 window=10m")
    return lines


def _app_logs(rng: random.Random, service: str, base: datetime) -> list[str]:
    svc = service or "inventory-api"
    lines: list[str] = []
    for i in range(40):
        t = i * 3.0
        lines.append(f"{_ts(base, t)} INFO  [{svc}] GET /healthz 200 {rng.randint(2, 9)}ms")
        lines.append(f"{_ts(base, t + 1)} ERROR [{svc}] java.lang.OutOfMemoryError: Java heap space")
        lines.append("    at com.corp.inventory.cache.ItemCache.load(ItemCache.java:212)")
        lines.append("    at com.corp.inventory.api.ItemController.list(ItemController.java:88)")
        lines.append("    at org.springframework.web.servlet.FrameworkServlet.service(FrameworkServlet.java:897)")
    lines.append(f"{_ts(base, 125)} CRITICAL [kubelet] container {svc} OOMKilled restartCount=3 limit=512Mi")
    return lines


def _edr_logs(rng: random.Random, host: str, base: datetime) -> list[str]:
    h = host or "LAP-ENG-0107"
    lines = [
        f"{_ts(base, i * 60)} WARN  [edr] BEACON host={h} dst=203.0.113.77:8443 interval=60s jitter=0.1 "
        f"proc=rundll32.exe hash=0x{rng.getrandbits(64):016x}"
        for i in range(30)
    ]
    lines.append(f"{_ts(base, 1800)} ERROR [edr] C2_PATTERN_MATCH host={h} family=CobaltStrike confidence=0.91")
    return lines


# =============================================================================
# Tools
# =============================================================================
@mcp.tool()
async def query_system_logs(
    source: LogSource,
    target: str = "",
    minutes: int = 60,
    min_level: Literal["DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"] = "DEBUG",
    max_lines: int = 1000,
) -> dict[str, Any]:
    """Read-only. Query centralized logs for a source (auth|idp|firewall|app|edr) filtered by target
    (username, IP, service or host). Returns raw lines, newest last."""
    await _simulate_io("query_system_logs", f"{source}:{target}")
    minutes = max(1, min(minutes, 24 * 60))
    base = _now() - timedelta(minutes=minutes)
    rng = random.Random(f"{source}:{target}")
    if source == "auth":
        db = await _conn()
        lines = _auth_logs(rng, target or "unknown", await _account(db, target or "unknown"), base)
    elif source == "idp":
        lines = _idp_logs(rng, target or "unknown", base)
    elif source == "firewall":
        lines = _firewall_logs(rng, target, base)
    elif source == "app":
        lines = _app_logs(rng, target, base)
    else:
        lines = _edr_logs(rng, target, base)

    threshold = _LEVELS.index(min_level)

    def _keep(line: str) -> bool:
        for idx, level in enumerate(_LEVELS):
            if f" {level} " in line or f" {level}  " in line:
                return idx >= threshold
        return True  # continuation lines (stack frames) inherit their parent's level

    filtered = [ln for ln in lines if _keep(ln)][-max(1, min(max_lines, 5000)):]
    return {"source": source, "target": target, "window_minutes": minutes,
            "line_count": len(filtered), "lines": filtered}


@mcp.tool()
async def get_user_profile(username: str) -> dict[str, Any]:
    """Read-only. Directory profile: tier (standard|admin|vip|service), lock state, MFA and sessions."""
    await _simulate_io("get_user_profile", username)
    db = await _conn()
    async with _lock:
        account = await _account(db, username)
        await _ensure_sessions(db, username)
        async with db.execute(
            "SELECT id, source_ip, created_at FROM sessions WHERE username = ? AND active = 1", (username,)
        ) as cur:
            sessions = [dict(r) for r in await cur.fetchall()]
    return {
        "username": account["username"],
        "tier": account["tier"],
        "department": account["department"],
        "locked": bool(account["locked"]),
        "lockouts_30d": account["lockouts_30d"],
        "mfa_enrolled": bool(account["mfa_enrolled"]),
        "active_sessions": sessions,
    }


@mcp.tool()
async def unlock_user_account(username: str, reason: str) -> dict[str, Any]:
    """Clear the directory lockout for a user. Idempotent."""
    await _simulate_io("unlock_user_account", username)
    db = await _conn()
    async with _lock:
        account = await _account(db, username)
        was_locked = bool(account["locked"])
        now = _now().isoformat()
        await db.execute(
            "UPDATE accounts SET locked = 0, last_unlocked_at = ? WHERE username = ?", (now, username)
        )
        await db.commit()
    log.info("account_unlocked", username=username, was_locked=was_locked)
    return {"username": username, "was_locked": was_locked, "locked": False,
            "unlocked_at": now, "reason": reason[:500]}


@mcp.tool()
async def revoke_user_session(username: str, reason: str) -> dict[str, Any]:
    """Revoke every active session / refresh token for a user, forcing re-authentication."""
    await _simulate_io("revoke_user_session", username)
    db = await _conn()
    async with _lock:
        await _account(db, username)
        await _ensure_sessions(db, username)
        now = _now().isoformat()
        cur = await db.execute(
            "UPDATE sessions SET active = 0, revoked_at = ? WHERE username = ? AND active = 1",
            (now, username),
        )
        revoked = cur.rowcount
        await db.commit()
    log.info("sessions_revoked", username=username, revoked=revoked)
    return {"username": username, "sessions_revoked": revoked, "revoked_at": now, "reason": reason[:500]}


@mcp.tool()
async def block_ip_address(ip_address: str, reason: str, duration_minutes: int = 1440) -> dict[str, Any]:
    """Block an IP or CIDR at the perimeter firewall for a duration (default 24h)."""
    await _simulate_io("block_ip_address", ip_address)
    network = ipaddress.ip_network(ip_address, strict=False)
    if network.prefixlen < 16:
        raise ValueError(f"refusing to block overly broad network {network} (prefix < /16)")
    duration_minutes = max(1, min(duration_minutes, 30 * 24 * 60))
    db = await _conn()
    now = _now()
    expires = now + timedelta(minutes=duration_minutes)
    async with _lock:
        await db.execute(
            """INSERT INTO blocked_ips (network, reason, blocked_at, expires_at) VALUES (?, ?, ?, ?)
               ON CONFLICT(network) DO UPDATE SET reason = excluded.reason, expires_at = excluded.expires_at""",
            (str(network), reason[:500], now.isoformat(), expires.isoformat()),
        )
        await db.commit()
    log.info("ip_blocked", network=str(network), minutes=duration_minutes)
    return {"network": str(network), "blocked": True, "expires_at": expires.isoformat()}


@mcp.tool()
async def restart_service(service: str, reason: str) -> dict[str, Any]:
    """Rolling restart of a service. Refuses if restarted 3+ times within the last hour."""
    await _simulate_io("restart_service", service)
    db = await _conn()
    now = _now()
    async with _lock:
        async with db.execute("SELECT * FROM services WHERE name = ?", (service,)) as cur:
            row = await cur.fetchone()
        restarts, last = (row["restarts"], row["last_restart_at"]) if row else (0, None)
        recent = last and now - datetime.fromisoformat(last) < timedelta(hours=1)
        if recent and restarts >= 3:
            raise ValueError(f"{service} restarted {restarts} times in the last hour; restart loop suspected")
        new_count = restarts + 1 if recent else 1
        await db.execute(
            """INSERT INTO services (name, status, restarts, last_restart_at) VALUES (?, 'running', ?, ?)
               ON CONFLICT(name) DO UPDATE SET status = 'running', restarts = excluded.restarts,
                   last_restart_at = excluded.last_restart_at""",
            (service, new_count, now.isoformat()),
        )
        await db.commit()
    log.info("service_restarted", service=service, restarts_last_hour=new_count)
    return {"service": service, "status": "running", "restarts_last_hour": new_count,
            "restarted_at": now.isoformat(), "reason": reason[:500]}


def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level, stream=sys.stderr)
    log.info("ops_mcp_starting", db=str(settings.ops_db_path), faults=settings.fault_injection_plan)
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
