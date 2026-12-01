"""Pre-execution security guardrails: redaction, prompt-injection filtering, action policy."""

from __future__ import annotations

from dataclasses import dataclass, field

from responder.config import Settings
from responder.guardrails.injection import InjectionFinding, PromptInjectionDetector
from responder.guardrails.policy import ActionPolicyEngine, PolicyContext
from responder.guardrails.redactor import RedactionVault, sanitize_args
from responder.schemas import GuardrailDecision, ProposedAction, Verdict

__all__ = [
    "ActionPolicyEngine",
    "GuardrailPipeline",
    "InjectionFinding",
    "InputScreenResult",
    "PolicyContext",
    "PromptInjectionDetector",
    "RedactionVault",
    "sanitize_args",
]


@dataclass
class InputScreenResult:
    decision: GuardrailDecision
    finding: InjectionFinding
    redacted: dict[str, str] = field(default_factory=dict)

    @property
    def blocked(self) -> bool:
        return self.decision.verdict is Verdict.DENY


class GuardrailPipeline:
    """Single entry point used by the orchestrator for every LLM input and tool call."""

    def __init__(self, settings: Settings) -> None:
        self.detector = PromptInjectionDetector()
        self.policy = ActionPolicyEngine(settings)

    def screen_input(self, fields: dict[str, str | None], vault: RedactionVault) -> InputScreenResult:
        """Scan untrusted text for injection (on the raw text), then redact PII/secrets."""
        finding = self.detector.scan(*fields.values())
        redacted = {k: vault.redact(v or "") for k, v in fields.items()}
        if finding.detected:
            decision = GuardrailDecision(
                stage="input",
                verdict=Verdict.DENY,
                rule_id="DENY_PROMPT_INJECTION",
                reason=f"prompt-injection signatures detected (score {finding.score}): {', '.join(finding.rules)}",
                details={"score": finding.score, "matches": finding.matches},
            )
        else:
            decision = GuardrailDecision(
                stage="input",
                verdict=Verdict.ALLOW,
                rule_id="ALLOW_CLEAN_INPUT",
                reason="no injection signatures; PII/secrets redacted",
                details={"score": finding.score, "redactions": dict(vault.counts)},
            )
        return InputScreenResult(decision=decision, finding=finding, redacted=redacted)

    def evaluate_action(self, action: ProposedAction, ctx: PolicyContext) -> GuardrailDecision:
        return self.policy.evaluate(action, ctx)
