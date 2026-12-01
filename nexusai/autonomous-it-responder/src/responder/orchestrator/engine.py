"""LangGraph ticket lifecycle:

INGESTED -> TRIAGED -> CONTEXT_LOADED -> INVESTIGATING -> GUARDRAIL_CHECK -> EXECUTING
         -> RESOLVED | ESCALATED | REJECTED

Every node is checkpointed to Redis (thread_id = correlation_id), so a crashed or
redelivered ticket resumes at the first unfinished node and never repeats completed steps.
All side effects go through MCP via the harness and are idempotent.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from langgraph.graph import END, START, StateGraph

from responder.agents import TriageAgent, WorkerAgent
from responder.config import Settings
from responder.context.builder import ContextBuilder
from responder.errors import A2AVerificationError
from responder.guardrails import GuardrailPipeline, PolicyContext, RedactionVault
from responder.harness.runtime import ToolHarness
from responder.observability import bind_correlation_id, clear_context, get_logger
from responder.optimization.log_compressor import LogCompressor
from responder.orchestrator.checkpointer import AsyncRedisCheckpointSaver
from responder.orchestrator.state import TicketState
from responder.orchestrator.store import TicketStore
from responder.schemas import (
    AGENT_SCOPES,
    CATEGORY_TO_AGENT,
    A2AEnvelope,
    AgentName,
    AlertEnvelope,
    AlertIn,
    Category,
    GuardrailDecision,
    InvestigationPlan,
    ProposedAction,
    TicketStatus,
    TicketView,
    TokenStats,
    ToolExecutionRecord,
    TriageResult,
    Verdict,
)

log = get_logger("orchestrator")
ORCH = AgentName.ORCHESTRATOR.value
_ALLOW_OPS = GuardrailDecision(stage="action", verdict=Verdict.ALLOW, rule_id="ALLOW_TICKET_OPERATION",
                               reason="orchestrator ticket bookkeeping")


@dataclass
class OrchestratorDeps:
    settings: Settings
    store: TicketStore
    harness: ToolHarness
    guardrails: GuardrailPipeline
    compressor: LogCompressor
    context: ContextBuilder
    triage: TriageAgent
    workers: dict[AgentName, WorkerAgent]
    checkpointer: AsyncRedisCheckpointSaver


class Orchestrator:
    def __init__(self, deps: OrchestratorDeps) -> None:
        self.d = deps
        self.graph = self._build().compile(checkpointer=deps.checkpointer)

    # =========================================================================
    # Public entry point
    # =========================================================================
    async def process(self, envelope: AlertEnvelope) -> TicketStatus:
        cid = envelope.correlation_id
        bind_correlation_id(cid)
        try:
            config = {"configurable": {"thread_id": cid}, "recursion_limit": 25}
            snapshot = await self.graph.aget_state(config)
            if snapshot.values and not snapshot.next:
                log.info("ticket_already_processed", outcome=snapshot.values.get("outcome"))
                return TicketStatus(snapshot.values.get("outcome", TicketStatus.FAILED))
            if snapshot.next:
                log.info("ticket_resuming", next=list(snapshot.next))
                final = await self.graph.ainvoke(None, config)
            else:
                await self.d.store.create(TicketView(correlation_id=cid, status=TicketStatus.INGESTED))
                initial: TicketState = {"correlation_id": cid, "alert": envelope.alert.model_dump(mode="json"),
                                        "token_stats": TokenStats().model_dump(), "llm_usage": []}
                final = await self.graph.ainvoke(initial, config)
            return TicketStatus(final["outcome"])
        finally:
            clear_context()

    # =========================================================================
    # Helpers
    # =========================================================================
    async def _ticket_op(self, cid: str, tool: str, args: dict[str, Any]) -> ToolExecutionRecord:
        record = await self.d.harness.execute(correlation_id=cid, agent=ORCH, tool=tool, arguments=args,
                                              decision=_ALLOW_OPS.model_copy(update={"tool": tool}))
        if record.outcome != "success":
            log.error("ticket_operation_failed", tool=tool, error=record.error)
        return record

    async def _record_decisions(self, cid: str, decisions: list[GuardrailDecision]) -> None:
        await self.d.store.update(cid, lambda v: v.guardrail_decisions.extend(decisions))

    # =========================================================================
    # Nodes
    # =========================================================================
    async def _ingest(self, state: TicketState) -> TicketState:
        cid = state["correlation_id"]
        alert = AlertIn.model_validate(state["alert"])
        vault = RedactionVault()
        screen = self.d.guardrails.screen_input(
            {"title": alert.title, "description": alert.description, "raw_logs": alert.raw_logs,
             "labels": json.dumps(alert.labels) if alert.labels else ""},
            vault,
        )
        compressed = self.d.compressor.compress(screen.redacted["raw_logs"]) if alert.raw_logs else None
        stats = compressed.stats if compressed else TokenStats()
        ticket = await self._ticket_op(cid, "create_ticket", {
            "correlation_id": cid, "title": screen.redacted["title"],
            "description": screen.redacted["description"], "affected_user": alert.affected_user,
            "affected_host": alert.affected_host, "source": alert.source,
        })
        itsm_id = (ticket.result or {}).get("id")
        await self.d.harness.audit.record(
            correlation_id=cid, agent="guardrails", event="input_screen",
            guardrail_verdict=screen.decision.verdict.value,
            outcome="rejected" if screen.blocked else "passed",
            detail=f"{screen.decision.rule_id}: {screen.decision.reason}",
        )
        await self._record_decisions(cid, [screen.decision])

        def _mut(v: TicketView) -> None:
            v.itsm_ticket_id = itsm_id
            v.token_stats = stats

        await self.d.store.update(cid, _mut)
        return {
            "itsm_ticket_id": itsm_id,
            "redacted": {"title": screen.redacted["title"], "description": screen.redacted["description"]},
            "vault": vault.to_dict(),
            "alert_evidence": compressed.text if compressed else "",
            "input_decision": screen.decision.model_dump(mode="json"),
            "rejection": screen.decision.model_dump(mode="json") if screen.blocked else None,
            "token_stats": stats.model_dump(),
        }

    async def _triage(self, state: TicketState) -> TicketState:
        cid, alert = state["correlation_id"], AlertIn.model_validate(state["alert"])
        vault = RedactionVault.from_dict(state["vault"])
        facts = {
            "source": alert.source, "title": state["redacted"]["title"],
            "description": state["redacted"]["description"],
            "affected_user": vault.redact(alert.affected_user or ""), "affected_host": alert.affected_host,
            "source_ip": alert.source_ip, "service": alert.service, "account_tier": alert.account_tier,
            "severity_hint": alert.severity_hint, "evidence": state.get("alert_evidence", ""),
        }
        result = await self.d.triage.classify(facts)
        triage: TriageResult = result.value
        if state.get("itsm_ticket_id"):
            await self._ticket_op(cid, "update_ticket", {
                "ticket_id": state["itsm_ticket_id"], "status": "IN_PROGRESS",
                "category": triage.category.value, "severity": triage.severity.value,
                "note": f"Triaged as {triage.category.value}/{triage.severity.value} "
                        f"(confidence {triage.confidence}); delegated to {triage.target_agent}. {triage.rationale}",
            })

        def _mut(v: TicketView) -> None:
            v.category, v.severity, v.assigned_agent = triage.category, triage.severity, triage.target_agent
            v.llm_usage.append({"agent": "triage_agent", **result.usage()})

        await self.d.store.transition(cid, TicketStatus.TRIAGED, triage.rationale, _mut)
        return {"triage": triage.model_dump(mode="json"),
                "llm_usage": [*state.get("llm_usage", []), {"agent": "triage_agent", **result.usage()}]}

    async def _load_context(self, state: TicketState) -> TicketState:
        cid, alert = state["correlation_id"], AlertIn.model_validate(state["alert"])
        triage = TriageResult.model_validate(state["triage"])
        agent = CATEGORY_TO_AGENT[triage.category]
        query = " ".join(filter(None, [state["redacted"]["title"], state["redacted"]["description"][:500],
                                       triage.category.value]))
        bundle = await self.d.context.build(
            agent=agent, category=triage.category.value, query=query, affected_user=alert.affected_user,
            affected_host=alert.affected_host, exclude_ticket_id=state.get("itsm_ticket_id"),
        )
        ctx = bundle.to_state()
        note = (f"runbooks={[r['runbook_id'] + ':' + r['section'] for r in ctx['runbooks']]}, "
                f"history={len(ctx['history'])}, tools={[t['name'] for t in ctx['tools']]}")
        await self.d.store.transition(cid, TicketStatus.CONTEXT_LOADED, note)
        return {"context": ctx}

    async def _investigate(self, state: TicketState) -> TicketState:
        cid, alert = state["correlation_id"], AlertIn.model_validate(state["alert"])
        triage = TriageResult.model_validate(state["triage"])
        target = CATEGORY_TO_AGENT[triage.category]
        await self.d.store.transition(cid, TicketStatus.INVESTIGATING, f"A2A delegation to {target.value}")
        envelope = A2AEnvelope.create(
            secret=self.d.settings.a2a_hmac_secret.get_secret_value(), correlation_id=cid,
            sender=AgentName.ORCHESTRATOR, target=target, scopes=AGENT_SCOPES[target],
            payload={
                "ticket": {
                    "itsm_ticket_id": state.get("itsm_ticket_id"), "category": triage.category.value,
                    "severity": triage.severity.value, "title": state["redacted"]["title"],
                    "description": state["redacted"]["description"], "affected_user": alert.affected_user,
                    "affected_host": alert.affected_host, "source_ip": alert.source_ip,
                    "service": alert.service, "account_tier": alert.account_tier,
                },
                "alert_evidence": state.get("alert_evidence", ""),
                "context": state["context"],
                "vault": state["vault"],
            },
        )
        await self.d.harness.audit.record(
            correlation_id=cid, agent=ORCH, event="a2a_delegation", outcome="sent",
            arguments={"target_agent": target.value, "scopes": envelope.allowed_scopes, "nonce": envelope.nonce},
            detail=f"signature={envelope.signature[:16]}…",
        )
        try:
            report = await self.d.workers[target].handle(envelope)
        except A2AVerificationError as exc:
            decision = GuardrailDecision(stage="input", verdict=Verdict.DENY, rule_id="DENY_A2A_VERIFICATION",
                                         reason=str(exc))
            await self.d.harness.audit.record(correlation_id=cid, agent=target.value, event="a2a_rejected",
                                              outcome="rejected", guardrail_verdict="DENY", detail=str(exc))
            await self._record_decisions(cid, [decision])
            return {"rejection": decision.model_dump(mode="json")}

        stats = TokenStats.model_validate(state["token_stats"]).merge(report.token_stats)
        usage = [*state.get("llm_usage", [])]
        if report.llm_usage:
            usage.append({"agent": target.value, **report.llm_usage})

        def _mut(v: TicketView) -> None:
            v.token_stats = stats
            v.summary = report.plan.summary
            v.actions.extend(report.diagnostics)
            if report.llm_usage:
                v.llm_usage.append({"agent": target.value, **report.llm_usage})
            if report.injection:
                v.guardrail_decisions.append(report.injection)

        await self.d.store.update(cid, _mut)
        if report.injection:
            await self.d.harness.audit.record(
                correlation_id=cid, agent="guardrails", event="log_injection_screen", outcome="rejected",
                guardrail_verdict="DENY", detail=report.injection.reason)
        return {
            "plan": report.plan.model_dump(mode="json"),
            "evidence": report.evidence,
            "vault": report.vault,
            "account_tier": alert.account_tier or report.account_tier,
            "token_stats": stats.model_dump(),
            "llm_usage": usage,
            "rejection": report.injection.model_dump(mode="json") if report.injection else None,
        }

    async def _guardrail_check(self, state: TicketState) -> TicketState:
        cid, alert = state["correlation_id"], AlertIn.model_validate(state["alert"])
        target = CATEGORY_TO_AGENT[Category(state["triage"]["category"])]
        plan = InvestigationPlan.model_validate(state["plan"])
        vault = RedactionVault.from_dict(state["vault"])
        ctx = PolicyContext(target, AGENT_SCOPES[target], state.get("account_tier"), alert.affected_user)
        decisions: list[GuardrailDecision] = []
        for action in plan.actions:
            real = ProposedAction(tool=action.tool, arguments=vault.restore(action.arguments),
                                  rationale=action.rationale)
            decision = self.d.guardrails.evaluate_action(real, ctx)
            decisions.append(decision)
            await self.d.harness.audit.record(
                correlation_id=cid, agent="guardrails", event="action_policy", tool_name=action.tool,
                arguments=real.arguments, guardrail_verdict=decision.verdict.value, outcome="evaluated",
                detail=f"{decision.rule_id}: {decision.reason}")
        summary = ", ".join(f"{d.tool}={d.verdict.value}" for d in decisions)
        await self.d.store.transition(cid, TicketStatus.GUARDRAIL_CHECK, summary,
                                      lambda v: v.guardrail_decisions.extend(decisions))
        denied = next((d for d in decisions if d.verdict is Verdict.DENY), None)
        return {"decisions": [d.model_dump(mode="json") for d in decisions],
                "rejection": denied.model_dump(mode="json") if denied else None}

    async def _execute(self, state: TicketState) -> TicketState:
        cid = state["correlation_id"]
        target = CATEGORY_TO_AGENT[Category(state["triage"]["category"])]
        plan = InvestigationPlan.model_validate(state["plan"])
        vault = RedactionVault.from_dict(state["vault"])
        await self.d.store.transition(cid, TicketStatus.EXECUTING)
        records: list[ToolExecutionRecord] = []
        for action, raw_decision in zip(plan.actions, state["decisions"], strict=True):
            decision = GuardrailDecision.model_validate(raw_decision)
            args = vault.restore(action.arguments)
            records.append(await self.d.harness.execute(
                correlation_id=cid, agent=target.value, tool=action.tool, arguments=args, decision=decision))
        await self.d.store.update(cid, lambda v: v.actions.extend(records))
        return {"executions": [r.model_dump(mode="json") for r in records]}

    async def _resolve(self, state: TicketState) -> TicketState:
        cid = state["correlation_id"]
        plan = InvestigationPlan.model_validate(state["plan"])
        executed = [ToolExecutionRecord.model_validate(r) for r in state.get("executions", [])]
        code = "AUTO_RESOLVED_" + "_".join(sorted({r.tool.upper() for r in executed})) if executed else "AUTO_RESOLVED"
        note = plan.resolution_note or plan.summary
        if tid := state.get("itsm_ticket_id"):
            evidence = (state.get("evidence") or "")[:2000]
            await self._ticket_op(cid, "update_ticket", {
                "ticket_id": tid, "note": f"{plan.summary}\nFindings: {'; '.join(plan.findings)}\n"
                                          f"Evidence (compressed):\n{evidence}"})
            await self._ticket_op(cid, "close_ticket", {"ticket_id": tid, "resolution_code": code,
                                                        "resolution_note": note})
        await self.d.store.transition(cid, TicketStatus.RESOLVED, code,
                                      lambda v: setattr(v, "resolution", note))
        log.info("ticket_resolved", code=code)
        return {"outcome": TicketStatus.RESOLVED.value}

    async def _escalate(self, state: TicketState) -> TicketState:
        cid = state["correlation_id"]
        plan = InvestigationPlan.model_validate(state["plan"])
        executions = [ToolExecutionRecord.model_validate(r) for r in state.get("executions", [])]
        decisions = [GuardrailDecision.model_validate(d) for d in state.get("decisions", [])]
        reasons = [f"{d.tool}: {d.rule_id} - {d.reason}" for d in decisions if d.verdict is Verdict.ESCALATE]
        reasons += [f"{r.tool}: automation {r.outcome} - {r.error}" for r in executions
                    if r.outcome in {"failed", "timeout", "circuit_open"}]
        if not reasons:
            reasons = [f"agent requested human review: {plan.summary}"]
        done = [f"{r.tool} ({r.outcome})" for r in executions if r.outcome == "success"]
        reason = "; ".join(reasons) + (f" | already executed: {', '.join(done)}" if done else "")
        severity = state.get("triage", {}).get("severity", "P2")
        privileged = any(d.rule_id == "ESCALATE_PRIVILEGED_ACCOUNT" for d in decisions)
        queue = {"ENDPOINT_SECURITY": "soc-tier2", "IAM_ACCESS": "iam-service-desk",
                 "INFRA_OUTAGE": "sre-oncall"}.get(state.get("triage", {}).get("category", ""), "service-desk")
        if tid := state.get("itsm_ticket_id"):
            await self._ticket_op(cid, "escalate_to_human", {
                "ticket_id": tid, "reason": reason[:3500], "queue": queue,
                "priority": "P1" if privileged or severity == "P1" else severity})
        await self.d.store.transition(cid, TicketStatus.ESCALATED, reason[:500],
                                      lambda v: setattr(v, "resolution", f"Escalated to {queue}: {reason}"))
        log.info("ticket_escalated", queue=queue)
        return {"outcome": TicketStatus.ESCALATED.value}

    async def _reject(self, state: TicketState) -> TicketState:
        cid = state["correlation_id"]
        decision = GuardrailDecision.model_validate(state["rejection"])
        reason = f"{decision.rule_id}: {decision.reason}"
        if tid := state.get("itsm_ticket_id"):
            await self._ticket_op(cid, "escalate_to_human", {
                "ticket_id": tid, "reason": f"Rejected for automation - {reason}"[:3500],
                "queue": "soc-security-review", "priority": "P2"})
            await self._ticket_op(cid, "close_ticket", {
                "ticket_id": tid, "resolution_code": "REJECTED_" + decision.rule_id,
                "resolution_note": f"Automation refused by guardrails. {reason}", "status": "REJECTED"})
        await self.d.harness.audit.record(correlation_id=cid, agent="guardrails", event="ticket_rejected",
                                          guardrail_verdict="DENY", outcome="rejected", detail=reason)
        await self.d.store.transition(cid, TicketStatus.REJECTED, reason,
                                      lambda v: setattr(v, "resolution", reason))
        log.warning("ticket_rejected", rule=decision.rule_id)
        return {"outcome": TicketStatus.REJECTED.value}

    # =========================================================================
    # Routing
    # =========================================================================
    @staticmethod
    def _after_ingest(state: TicketState) -> str:
        return "reject" if state.get("rejection") else "triage"

    @staticmethod
    def _after_investigate(state: TicketState) -> str:
        if state.get("rejection"):
            return "reject"
        plan = state.get("plan") or {}
        if not plan.get("actions"):
            return "escalate"
        return "guardrail_check"

    @staticmethod
    def _after_guardrails(state: TicketState) -> str:
        return "reject" if state.get("rejection") else "execute"

    @staticmethod
    def _after_execute(state: TicketState) -> str:
        plan = state.get("plan") or {}
        outcomes = {r["outcome"] for r in state.get("executions", [])}
        if outcomes - {"success"} or plan.get("requires_human"):
            return "escalate"
        return "resolve"

    def _build(self) -> StateGraph:
        g = StateGraph(TicketState)
        for name, fn in (
            ("ingest", self._ingest), ("triage", self._triage), ("load_context", self._load_context),
            ("investigate", self._investigate), ("guardrail_check", self._guardrail_check),
            ("execute", self._execute), ("resolve", self._resolve), ("escalate", self._escalate),
            ("reject", self._reject),
        ):
            g.add_node(name, fn)
        g.add_edge(START, "ingest")
        g.add_conditional_edges("ingest", self._after_ingest, ["triage", "reject"])
        g.add_edge("triage", "load_context")
        g.add_edge("load_context", "investigate")
        g.add_conditional_edges("investigate", self._after_investigate, ["reject", "escalate", "guardrail_check"])
        g.add_conditional_edges("guardrail_check", self._after_guardrails, ["reject", "execute"])
        g.add_conditional_edges("execute", self._after_execute, ["resolve", "escalate"])
        for terminal in ("resolve", "escalate", "reject"):
            g.add_edge(terminal, END)
        return g
