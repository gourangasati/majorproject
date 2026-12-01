"""Agents: triage, specialised workers (IAM / SecOps / Infra) and the LLM factory."""

from responder.agents.base import AgentDeps, WorkerAgent, WorkerReport
from responder.agents.llm import LLMClient, LLMResult
from responder.agents.triage import TriageAgent
from responder.agents.workers import IAMAgent, InfraAgent, SecOpsAgent
from responder.schemas import AgentName

__all__ = [
    "AgentDeps", "IAMAgent", "InfraAgent", "LLMClient", "LLMResult", "SecOpsAgent", "TriageAgent",
    "WorkerAgent", "WorkerReport", "build_workers",
]


def build_workers(deps: AgentDeps) -> dict[AgentName, WorkerAgent]:
    return {agent.name: agent for agent in (IAMAgent(deps), SecOpsAgent(deps), InfraAgent(deps))}
