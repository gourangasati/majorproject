"""Just-in-time context assembly: the minimal, high-signal context a worker agent needs."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from responder.config import Settings
from responder.context.runbook_index import RunbookChunk, RunbookIndex
from responder.mcp_tools.client import MCPClientManager, ToolSpec
from responder.observability import get_logger
from responder.schemas import AGENT_PLANNING_TOOLS, AgentName

log = get_logger("context.builder")


@dataclass
class ContextBundle:
    runbooks: list[RunbookChunk] = field(default_factory=list)
    history: list[dict[str, Any]] = field(default_factory=list)
    tools: list[ToolSpec] = field(default_factory=list)

    def to_state(self) -> dict[str, Any]:
        return {
            "runbooks": [
                {"runbook_id": r.runbook_id, "section": r.section, "score": r.score, "text": r.text}
                for r in self.runbooks
            ],
            "history": self.history,
            "tools": [t.as_prompt_schema() for t in self.tools],
        }

    @staticmethod
    def render(state: dict[str, Any]) -> str:
        """Render the persisted context into compact prompt sections."""
        runbooks = "\n\n".join(f"[{r['runbook_id']} · {r['section']}]\n{r['text']}" for r in state["runbooks"])
        history = "\n".join(
            f"- {h['id']} ({h.get('closed_at', '')[:10]}) {h['title']} -> {h['resolution_code']}: "
            f"{h['resolution_note']}"
            for h in state["history"]
        ) or "- none"
        tools = json.dumps(state["tools"], separators=(",", ":"))
        return (
            f"## Relevant runbook policy\n{runbooks or '- none'}\n\n"
            f"## Recent resolved tickets for this user/host\n{history}\n\n"
            f"## Tools you may propose (JSON schemas)\n{tools}"
        )


class ContextBuilder:
    def __init__(self, settings: Settings, index: RunbookIndex, mcp: MCPClientManager) -> None:
        self._s = settings
        self._index = index
        self._mcp = mcp

    async def build(
        self,
        *,
        agent: AgentName,
        category: str,
        query: str,
        affected_user: str | None,
        affected_host: str | None,
        exclude_ticket_id: str | None,
    ) -> ContextBundle:
        runbooks = await self._index.search(query, category=category, top_k=self._s.runbook_top_k)
        history: list[dict[str, Any]] = []
        if self._s.history_limit and (affected_user or affected_host):
            result = await self._mcp.call_tool(
                "get_ticket_history",
                {"affected_user": affected_user, "affected_host": affected_host,
                 "limit": self._s.history_limit, "exclude_ticket_id": exclude_ticket_id},
            )
            history = result.get("tickets", [])
        tools = self._mcp.specs_for(AGENT_PLANNING_TOOLS[agent])
        log.info("context_built", agent=agent.value, runbooks=[f"{r.runbook_id}:{r.section}" for r in runbooks],
                 history=len(history), tools=[t.name for t in tools])
        return ContextBundle(runbooks=runbooks, history=history, tools=tools)
