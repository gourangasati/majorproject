"""LangGraph state for one ticket. Values are JSON-friendly so checkpoints stay portable."""

from __future__ import annotations

from typing import Any, TypedDict


class TicketState(TypedDict, total=False):
    correlation_id: str
    alert: dict[str, Any]              # AlertIn (raw, as received)
    itsm_ticket_id: str
    redacted: dict[str, str]           # redacted title/description
    vault: dict[str, Any]              # RedactionVault mapping (pseudonymised identifiers)
    alert_evidence: str                # compressed + redacted alert logs
    input_decision: dict[str, Any]     # GuardrailDecision of the input screen
    triage: dict[str, Any]             # TriageResult
    context: dict[str, Any]            # ContextBundle.to_state()
    plan: dict[str, Any]               # InvestigationPlan
    evidence: str
    account_tier: str | None
    rejection: dict[str, Any] | None   # GuardrailDecision that caused REJECTED
    decisions: list[dict[str, Any]]    # action GuardrailDecisions (aligned with plan.actions)
    executions: list[dict[str, Any]]   # ToolExecutionRecords
    token_stats: dict[str, Any]        # TokenStats
    llm_usage: list[dict[str, Any]]
    outcome: str
