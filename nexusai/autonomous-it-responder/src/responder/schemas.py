"""Shared domain models, tool/agent scope registry and the HMAC-signed A2A envelope."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from responder.errors import A2AVerificationError


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_correlation_id() -> str:
    return f"cor-{uuid.uuid4().hex}"


# =============================================================================
# Enumerations
# =============================================================================
class TicketStatus(StrEnum):
    INGESTED = "INGESTED"
    TRIAGED = "TRIAGED"
    CONTEXT_LOADED = "CONTEXT_LOADED"
    INVESTIGATING = "INVESTIGATING"
    GUARDRAIL_CHECK = "GUARDRAIL_CHECK"
    EXECUTING = "EXECUTING"
    RESOLVED = "RESOLVED"
    ESCALATED = "ESCALATED"
    REJECTED = "REJECTED"
    FAILED = "FAILED"

    @property
    def is_terminal(self) -> bool:
        return self in TERMINAL_STATUSES


TERMINAL_STATUSES = frozenset(
    {TicketStatus.RESOLVED, TicketStatus.ESCALATED, TicketStatus.REJECTED, TicketStatus.FAILED}
)


class Category(StrEnum):
    IAM_ACCESS = "IAM_ACCESS"
    ENDPOINT_SECURITY = "ENDPOINT_SECURITY"
    INFRA_OUTAGE = "INFRA_OUTAGE"


class Severity(StrEnum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class Verdict(StrEnum):
    ALLOW = "ALLOW"
    ESCALATE = "ESCALATE"
    DENY = "DENY"


AccountTier = Literal["standard", "admin", "vip", "service"]


# =============================================================================
# Agent / tool scope registry (single source of truth for least privilege)
# =============================================================================
class AgentName(StrEnum):
    ORCHESTRATOR = "orchestrator"
    TRIAGE = "triage_agent"
    IAM = "iam_agent"
    SECOPS = "secops_agent"
    INFRA = "infra_agent"


TOOL_SCOPES: dict[str, str] = {
    # ITSM server
    "create_ticket": "itsm:write",
    "get_ticket": "itsm:read",
    "get_ticket_history": "itsm:read",
    "update_ticket": "itsm:write",
    "close_ticket": "itsm:write",
    "escalate_to_human": "itsm:write",
    # Enterprise ops server
    "query_system_logs": "logs:read",
    "get_user_profile": "iam:read",
    "unlock_user_account": "iam:unlock",
    "revoke_user_session": "iam:revoke",
    "block_ip_address": "net:block",
    "restart_service": "infra:restart",
}

READ_ONLY_TOOLS: frozenset[str] = frozenset(
    {"get_ticket", "get_ticket_history", "query_system_logs", "get_user_profile"}
)

AGENT_SCOPES: dict[AgentName, frozenset[str]] = {
    AgentName.IAM: frozenset({"itsm:read", "itsm:write", "logs:read", "iam:read", "iam:unlock"}),
    AgentName.SECOPS: frozenset(
        {"itsm:read", "itsm:write", "logs:read", "iam:read", "iam:revoke", "net:block"}
    ),
    AgentName.INFRA: frozenset({"itsm:read", "itsm:write", "logs:read", "infra:restart"}),
}

# Tools whose schemas are offered to a worker's LLM (ticket bookkeeping is done by the
# orchestrator, so the planner only sees diagnostic + remediation tools).
AGENT_PLANNING_TOOLS: dict[AgentName, tuple[str, ...]] = {
    AgentName.IAM: ("query_system_logs", "get_user_profile", "unlock_user_account"),
    AgentName.SECOPS: (
        "query_system_logs",
        "get_user_profile",
        "revoke_user_session",
        "block_ip_address",
    ),
    AgentName.INFRA: ("query_system_logs", "restart_service"),
}

CATEGORY_TO_AGENT: dict[Category, AgentName] = {
    Category.IAM_ACCESS: AgentName.IAM,
    Category.ENDPOINT_SECURITY: AgentName.SECOPS,
    Category.INFRA_OUTAGE: AgentName.INFRA,
}


def tools_for_scopes(scopes: frozenset[str] | set[str]) -> frozenset[str]:
    return frozenset(tool for tool, scope in TOOL_SCOPES.items() if scope in scopes)


# =============================================================================
# Ingestion models
# =============================================================================
class AlertIn(BaseModel):
    """Inbound IT / security alert webhook payload."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    source: str = Field(min_length=1, max_length=100, description="Emitting system, e.g. 'okta', 'crowdstrike'")
    title: str = Field(min_length=3, max_length=500)
    description: str = Field(default="", max_length=20_000)
    affected_user: str | None = Field(default=None, max_length=200)
    affected_host: str | None = Field(default=None, max_length=200)
    source_ip: str | None = Field(default=None, max_length=64)
    service: str | None = Field(default=None, max_length=100)
    account_tier: AccountTier | None = None
    severity_hint: Severity | None = None
    raw_logs: str = Field(default="", description="Raw log excerpt attached by the emitter")
    labels: dict[str, str] = Field(default_factory=dict)

    @field_validator("labels")
    @classmethod
    def _bound_labels(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 50:
            raise ValueError("at most 50 labels are allowed")
        return value


class AlertEnvelope(BaseModel):
    """Message published to `it.alerts.raw`."""

    correlation_id: str
    received_at: datetime = Field(default_factory=utcnow)
    alert: AlertIn


class DeadLetter(BaseModel):
    """Message published to `it.alerts.dlq`."""

    correlation_id: str | None = None
    stage: Literal["api", "consumer", "orchestrator"]
    reason: str
    error: str
    raw: str = Field(description="Original payload (truncated)")
    failed_at: datetime = Field(default_factory=utcnow)


class AlertAccepted(BaseModel):
    correlation_id: str
    status: TicketStatus = TicketStatus.INGESTED
    ticket_url: str


# =============================================================================
# Agent decision models
# =============================================================================
class TriageResult(BaseModel):
    category: Category
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str
    target_agent: AgentName | None = None


class ProposedAction(BaseModel):
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    rationale: str = ""


class InvestigationPlan(BaseModel):
    summary: str
    findings: list[str] = Field(default_factory=list)
    actions: list[ProposedAction] = Field(default_factory=list)
    resolution_note: str = ""
    requires_human: bool = False


# =============================================================================
# Guardrails / optimisation / harness records
# =============================================================================
class GuardrailDecision(BaseModel):
    stage: Literal["input", "action"]
    verdict: Verdict
    rule_id: str
    reason: str
    tool: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    decided_at: datetime = Field(default_factory=utcnow)


class TokenStats(BaseModel):
    tokens_before: int = 0
    tokens_after: int = 0
    compression_ratio: float = Field(default=0.0, description="Fraction of tokens removed (0..1)")
    lines_before: int = 0
    lines_after: int = 0
    duplicates_collapsed: int = 0
    noise_lines_dropped: int = 0
    truncated: bool = False

    def merge(self, other: TokenStats) -> TokenStats:
        before = self.tokens_before + other.tokens_before
        after = self.tokens_after + other.tokens_after
        return TokenStats(
            tokens_before=before,
            tokens_after=after,
            compression_ratio=round(1 - after / before, 4) if before else 0.0,
            lines_before=self.lines_before + other.lines_before,
            lines_after=self.lines_after + other.lines_after,
            duplicates_collapsed=self.duplicates_collapsed + other.duplicates_collapsed,
            noise_lines_dropped=self.noise_lines_dropped + other.noise_lines_dropped,
            truncated=self.truncated or other.truncated,
        )


ExecutionOutcome = Literal["success", "failed", "blocked", "escalated", "circuit_open", "timeout"]


class ToolExecutionRecord(BaseModel):
    agent: str
    tool: str
    sanitized_args: dict[str, Any]
    guardrail_verdict: Verdict
    outcome: ExecutionOutcome
    retries: int = 0
    latency_ms: float = 0.0
    result: Any = None
    error: str | None = None


class AuditEntry(BaseModel):
    id: int
    ts: datetime
    correlation_id: str
    agent: str
    event: str
    tool_name: str | None
    sanitized_args: dict[str, Any]
    guardrail_verdict: str | None
    retries: int
    latency_ms: float
    outcome: str
    detail: str | None
    entry_hash: str


class StatusTransition(BaseModel):
    status: TicketStatus
    at: datetime = Field(default_factory=utcnow)
    note: str = ""


class TicketView(BaseModel):
    """Externally visible ticket state (GET /api/v1/tickets/{correlation_id})."""

    correlation_id: str
    status: TicketStatus
    itsm_ticket_id: str | None = None
    category: Category | None = None
    severity: Severity | None = None
    assigned_agent: AgentName | None = None
    summary: str | None = None
    resolution: str | None = None
    error: str | None = None
    token_stats: TokenStats = Field(default_factory=TokenStats)
    llm_usage: list[dict[str, Any]] = Field(default_factory=list)
    guardrail_decisions: list[GuardrailDecision] = Field(default_factory=list)
    actions: list[ToolExecutionRecord] = Field(default_factory=list)
    history: list[StatusTransition] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    audit_trail: list[AuditEntry] = Field(default_factory=list)


# =============================================================================
# Secure Agent-to-Agent (A2A) envelope
# =============================================================================
class A2AEnvelope(BaseModel):
    """HMAC-SHA256 signed delegation message between agents.

    The signature covers the canonical JSON (sorted keys, no whitespace) of every field
    except ``signature``. Workers verify signature, freshness, target and scopes before
    acting, and the orchestrator rejects replayed nonces.
    """

    model_config = ConfigDict(frozen=True)

    correlation_id: str
    sender_agent: AgentName
    target_agent: AgentName
    allowed_scopes: list[str]
    timestamp: float
    nonce: str
    payload: dict[str, Any]
    signature: str = ""

    def _canonical(self) -> bytes:
        body = self.model_dump(mode="json", exclude={"signature"})
        body["allowed_scopes"] = sorted(body["allowed_scopes"])
        return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

    @staticmethod
    def _mac(secret: str, message: bytes) -> str:
        return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()

    @classmethod
    def create(
        cls,
        *,
        secret: str,
        correlation_id: str,
        sender: AgentName,
        target: AgentName,
        scopes: frozenset[str] | set[str] | list[str],
        payload: dict[str, Any],
    ) -> A2AEnvelope:
        unsigned = cls(
            correlation_id=correlation_id,
            sender_agent=sender,
            target_agent=target,
            allowed_scopes=sorted(scopes),
            timestamp=time.time(),
            nonce=secrets.token_hex(16),
            payload=payload,
        )
        return unsigned.model_copy(update={"signature": cls._mac(secret, unsigned._canonical())})

    def verify(
        self,
        *,
        secret: str,
        expected_target: AgentName,
        required_scopes: frozenset[str] | set[str] = frozenset(),
        max_skew_seconds: int = 60,
        now: float | None = None,
    ) -> None:
        """Raise :class:`A2AVerificationError` unless the envelope is authentic and authorised."""
        expected = self._mac(secret, self._canonical())
        if not self.signature or not hmac.compare_digest(expected, self.signature):
            raise A2AVerificationError("invalid HMAC signature")
        now = time.time() if now is None else now
        if abs(now - self.timestamp) > max_skew_seconds:
            raise A2AVerificationError(f"envelope expired (skew {now - self.timestamp:.1f}s)")
        if self.target_agent != expected_target:
            raise A2AVerificationError(
                f"envelope addressed to {self.target_agent}, not {expected_target}"
            )
        missing = set(required_scopes) - set(self.allowed_scopes)
        if missing:
            raise A2AVerificationError(f"envelope lacks required scopes: {sorted(missing)}")
