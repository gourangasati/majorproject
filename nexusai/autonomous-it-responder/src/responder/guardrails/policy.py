"""Action Policy Engine: deterministic ALLOW / ESCALATE / DENY verdicts for proposed tool calls.

Evaluation is fail-closed: anything not explicitly allowed is escalated or denied.
Rule order: DENY (scope, destructive, unknown) -> ESCALATE (high impact) -> ALLOW.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

from responder.config import Settings
from responder.schemas import (
    READ_ONLY_TOOLS,
    TOOL_SCOPES,
    AccountTier,
    AgentName,
    GuardrailDecision,
    ProposedAction,
    Verdict,
)

_DESTRUCTIVE_TOOL_RE = re.compile(
    r"(disable|delete|drop|truncate|destroy|wipe|purge|format|shutdown|terminate|uninstall|"
    r"remove_(user|account|database|firewall)|firewall_(off|disable)|scale_to_zero)",
    re.I,
)
_DESTRUCTIVE_ARG_RE = re.compile(
    r"(\brm\s+-rf\b|\bdrop\s+(table|database)\b|\btruncate\b|\bdelete\s+from\b|\bdisable\b.{0,20}"
    r"\b(firewall|edr|antivirus|logging|audit|mfa)\b|\bformat\s+c:)",
    re.I,
)
_PRIVILEGED_TIERS: frozenset[str] = frozenset({"admin", "vip", "service"})


@dataclass(frozen=True)
class PolicyContext:
    agent: AgentName
    allowed_scopes: frozenset[str]
    account_tier: AccountTier | None = None
    affected_user: str | None = None


class ActionPolicyEngine:
    def __init__(self, settings: Settings) -> None:
        self._s = settings

    # -- helpers ---------------------------------------------------------------
    def is_privileged_user(self, username: str | None, tier: str | None = None) -> bool:
        if tier in _PRIVILEGED_TIERS:
            return True
        if not username:
            return False
        name = username.lower().split("@", 1)[0]
        if name in self._s.privileged_user_set:
            return True
        return any(name.startswith(m) or name.endswith(m) for m in self._s.privileged_marker_list)

    def _is_internal(self, network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
        return any(network.overlaps(internal) for internal in self._s.internal_networks)

    @staticmethod
    def _decision(verdict: Verdict, rule_id: str, reason: str, action: ProposedAction,
                  **details: Any) -> GuardrailDecision:
        return GuardrailDecision(stage="action", verdict=verdict, rule_id=rule_id, reason=reason,
                                 tool=action.tool, details=details)

    # -- evaluation ------------------------------------------------------------
    def evaluate(self, action: ProposedAction, ctx: PolicyContext) -> GuardrailDecision:
        tool, args = action.tool, action.arguments
        flat_args = " ".join(str(v) for v in args.values())

        # ---------------- DENY ----------------
        if _DESTRUCTIVE_TOOL_RE.search(tool):
            return self._decision(Verdict.DENY, "DENY_DESTRUCTIVE_TOOL",
                                  f"'{tool}' is a destructive operation and is never automated", action)
        if tool not in TOOL_SCOPES:
            return self._decision(Verdict.DENY, "DENY_UNKNOWN_TOOL",
                                  f"'{tool}' is not a registered tool", action)
        scope = TOOL_SCOPES[tool]
        if scope not in ctx.allowed_scopes:
            return self._decision(Verdict.DENY, "DENY_OUT_OF_SCOPE",
                                  f"{ctx.agent} lacks scope '{scope}' required by '{tool}'", action,
                                  required_scope=scope)
        if _DESTRUCTIVE_ARG_RE.search(flat_args):
            return self._decision(Verdict.DENY, "DENY_DESTRUCTIVE_ARGUMENTS",
                                  "arguments contain destructive instructions", action)

        # ---------------- READ-ONLY ----------------
        if tool in READ_ONLY_TOOLS:
            return self._decision(Verdict.ALLOW, "ALLOW_READ_ONLY", "read-only query", action)

        # ---------------- tool-specific ----------------
        if tool in {"unlock_user_account", "revoke_user_session"}:
            username = str(args.get("username") or "")
            if not username:
                return self._decision(Verdict.DENY, "DENY_MISSING_TARGET", "username is required", action)
            tier = ctx.account_tier if (ctx.affected_user or "").lower() == username.lower() else None
            if self.is_privileged_user(username, tier):
                return self._decision(
                    Verdict.ESCALATE, "ESCALATE_PRIVILEGED_ACCOUNT",
                    f"'{tool}' targets privileged/VIP account '{username}'; requires human approval "
                    f"(RB-SEC-002 §5)", action, username=username, tier=tier)
            verb = "unlock" if tool == "unlock_user_account" else "session revocation"
            return self._decision(Verdict.ALLOW, "ALLOW_STANDARD_ACCOUNT",
                                  f"standard-user {verb} is pre-approved", action, username=username)

        if tool == "block_ip_address":
            raw = str(args.get("ip_address") or "")
            try:
                network = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                return self._decision(Verdict.DENY, "DENY_INVALID_IP", f"'{raw}' is not an IP/CIDR", action)
            if network.prefixlen < 16:
                return self._decision(Verdict.DENY, "DENY_BROAD_BLOCK",
                                      f"blocking {network} would cut off large address space", action)
            if self._is_internal(network):
                return self._decision(Verdict.ESCALATE, "ESCALATE_INTERNAL_CIDR",
                                      f"{network} is internal; blocking risks a self-inflicted outage",
                                      action, network=str(network))
            return self._decision(Verdict.ALLOW, "ALLOW_EXTERNAL_BLOCK",
                                  f"external address {network} may be blocked", action)

        if tool == "restart_service":
            service = str(args.get("service") or "").lower()
            if service in self._s.critical_service_set:
                return self._decision(Verdict.ESCALATE, "ESCALATE_CRITICAL_SERVICE",
                                      f"'{service}' is a critical service (RB-INF-003 §5)", action)
            return self._decision(Verdict.ALLOW, "ALLOW_SERVICE_RESTART",
                                  f"non-critical service '{service}' restart is pre-approved", action)

        if tool in {"create_ticket", "update_ticket", "close_ticket", "escalate_to_human"}:
            return self._decision(Verdict.ALLOW, "ALLOW_TICKET_OPERATION", "ticket bookkeeping", action)

        return self._decision(Verdict.ESCALATE, "ESCALATE_DEFAULT",
                              f"no explicit allow rule for '{tool}'", action)
