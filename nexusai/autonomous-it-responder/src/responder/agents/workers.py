"""Specialised worker agents: IAM, SecOps and Infra."""

from __future__ import annotations

import ipaddress
from typing import Any

from responder.agents.base import WorkerAgent
from responder.schemas import AgentName, InvestigationPlan, ProposedAction


class IAMAgent(WorkerAgent):
    name = AgentName.IAM
    system_prompt = """You are the IAM Agent. You resolve account lockouts, MFA issues and standard access
requests following runbook RB-IAM-001. Investigate authentication evidence, decide whether the lockout
is benign (stale credential on a single registered device) and, if so, propose unlock_user_account.
Never reset passwords or MFA without identity verification; those require a human."""

    def diagnostics(self, ticket: dict[str, Any]) -> list[ProposedAction]:
        user = ticket.get("affected_user")
        if not user:
            return []
        return [
            ProposedAction(tool="get_user_profile", arguments={"username": user}),
            ProposedAction(tool="query_system_logs", arguments={"source": "auth", "target": user, "minutes": 60}),
        ]

    def mock_plan(self, ticket: dict[str, Any], signals: set[str], profile: dict[str, Any] | None) -> InvestigationPlan:
        user = ticket.get("affected_user")
        text = f"{ticket.get('title')} {ticket.get('description')}".lower()
        if not user:
            return InvestigationPlan(summary="No affected user supplied; cannot act.", requires_human=True)
        if "mfa" in text or "authenticator" in text:
            return InvestigationPlan(
                summary="MFA change requested; RB-IAM-001 §6 requires identity verification by a human.",
                findings=["MFA reset requested"], requires_human=True)
        locked = "ACCOUNT_LOCKED" in signals or bool((profile or {}).get("locked"))
        benign = "single registered device" in signals or "no successful login from new ASN" in signals
        if locked and benign:
            return InvestigationPlan(
                summary=f"Benign lockout for {user}: repeated bad-password attempts from one registered "
                        f"device (stale cached credential).",
                findings=["AUTH_FAILURE burst from a single known workstation",
                          "No successful login from an unusual ASN/geography",
                          "Account currently locked by threshold policy"],
                actions=[ProposedAction(
                    tool="unlock_user_account",
                    arguments={"username": user,
                               "reason": "Benign lockout from stale credential on registered device (RB-IAM-001 §4)"},
                    rationale="Runbook pre-approves unlock for benign single-device lockouts.")],
                resolution_note="Account unlocked. User advised to update saved credentials on the device "
                                "that keeps presenting the old password (mail client / mapped drive).",
            )
        if locked:
            return InvestigationPlan(
                summary="Lockout with suspicious pattern (multiple sources or unknown ASN); human review.",
                findings=["Lockout pattern not attributable to one registered device"], requires_human=True)
        return InvestigationPlan(summary="Account is not locked; nothing to remediate.",
                                 findings=["No active lockout"], requires_human=True)


class SecOpsAgent(WorkerAgent):
    name = AgentName.SECOPS
    system_prompt = """You are the SecOps Agent. You contain threats following runbook RB-SEC-002:
block malicious external IPs, revoke compromised sessions, and record evidence. Map findings to MITRE
ATT&CK where possible. Propose containment that matches the evidence; policy enforcement happens later."""

    def diagnostics(self, ticket: dict[str, Any]) -> list[ProposedAction]:
        calls: list[ProposedAction] = []
        if user := ticket.get("affected_user"):
            calls.append(ProposedAction(tool="get_user_profile", arguments={"username": user}))
            calls.append(ProposedAction(tool="query_system_logs", arguments={"source": "idp", "target": user}))
        if ip := ticket.get("source_ip"):
            calls.append(ProposedAction(tool="query_system_logs", arguments={"source": "firewall", "target": ip}))
        if host := ticket.get("affected_host"):
            calls.append(ProposedAction(tool="query_system_logs", arguments={"source": "edr", "target": host,
                                                                              "min_level": "WARN"}))
        return calls

    def mock_plan(self, ticket: dict[str, Any], signals: set[str], profile: dict[str, Any] | None) -> InvestigationPlan:
        user, ip = ticket.get("affected_user"), ticket.get("source_ip")
        actions: list[ProposedAction] = []
        findings: list[str] = []
        compromised = bool(signals & {"IMPOSSIBLE_TRAVEL", "TOKEN_REUSE", "session_active=true"})
        if ip:
            try:
                external = not ipaddress.ip_address(ip.split("/")[0]).is_private
            except ValueError:
                external = False
            findings.append(f"Source IP {ip} is {'external' if external else 'internal/invalid'}")
            if "DENY" in signals or "SIGNATURE" in signals or compromised:
                actions.append(ProposedAction(
                    tool="block_ip_address",
                    arguments={"ip_address": ip, "reason": "Attacker infrastructure (RB-SEC-002 §4)",
                               "duration_minutes": 1440},
                    rationale="Contain further access from the attacking address."))
        if user and compromised:
            findings.append("Impossible travel / token reuse with an active session (T1539, T1078)")
            actions.append(ProposedAction(
                tool="revoke_user_session",
                arguments={"username": user, "reason": "Suspected session token theft (RB-SEC-002 §4)"},
                rationale="Invalidate the stolen session token."))
        if "C2_PATTERN_MATCH" in signals or "BEACON" in signals:
            findings.append("C2 beaconing detected on endpoint; host isolation requires a human (T1071)")
        if not actions:
            return InvestigationPlan(summary="No automatable containment identified; analyst review required.",
                                     findings=findings, requires_human=True)
        return InvestigationPlan(
            summary=f"Compromise indicators for {user or ip}; containment proposed.",
            findings=findings, actions=actions,
            resolution_note="Threat contained: attacker IP blocked and compromised sessions revoked.")


class InfraAgent(WorkerAgent):
    name = AgentName.INFRA
    system_prompt = """You are the Infra Agent. You diagnose service failures following runbook RB-INF-003.
Classify the failure mode (OOM, disk full, dependency timeout, crash loop after deploy). Restarts are
appropriate only for OOM or hung processes on non-critical services; dependency timeouts and crash loops
after deploy must not be restarted."""

    def diagnostics(self, ticket: dict[str, Any]) -> list[ProposedAction]:
        service = ticket.get("service") or ticket.get("affected_host") or ""
        return [ProposedAction(tool="query_system_logs",
                               arguments={"source": "app", "target": service, "minutes": 30, "min_level": "WARN"})]

    def mock_plan(self, ticket: dict[str, Any], signals: set[str], profile: dict[str, Any] | None) -> InvestigationPlan:
        service = ticket.get("service")
        if not service:
            return InvestigationPlan(summary="No service identified; cannot act.", requires_human=True)
        if "connection timed out" in signals:
            return InvestigationPlan(summary=f"{service} failing on a downstream dependency; restart won't help.",
                                     findings=["Dependency timeout"], requires_human=True)
        if signals & {"OOMKilled", "OutOfMemoryError"}:
            return InvestigationPlan(
                summary=f"{service} is OOMKilled (Java heap exhaustion).",
                findings=["Repeated java.lang.OutOfMemoryError", "Container OOMKilled by kubelet"],
                actions=[ProposedAction(tool="restart_service",
                                        arguments={"service": service, "reason": "OOMKilled (RB-INF-003 §4)"},
                                        rationale="Rolling restart restores service; tune memory in follow-up.")],
                resolution_note="Rolling restart completed; follow-up opened to raise the memory limit.")
        return InvestigationPlan(summary=f"Failure mode for {service} not recognised.", requires_human=True)
