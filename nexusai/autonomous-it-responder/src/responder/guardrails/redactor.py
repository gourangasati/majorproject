"""PII & secret redaction applied to every LLM input and to audit-logged tool arguments.

Secrets (passwords, bearer tokens, JWTs, API keys, SSNs, card numbers) are masked
irreversibly. Email addresses are *pseudonymised* into stable placeholders (``<EMAIL_1>``)
so the LLM can still reason about "the same user", and the placeholders are restored in
approved tool arguments by :meth:`RedactionVault.restore` just before execution.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
     "[REDACTED_PRIVATE_KEY]"),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*"), "Bearer [REDACTED_TOKEN]"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"), "[REDACTED_JWT]"),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("api_key", re.compile(r"\b(?:sk|pk|rk)[-_](?:live|test|ant|proj)?[-_]?[A-Za-z0-9]{16,}\b"), "[REDACTED_API_KEY]"),
    ("credential_kv", re.compile(
        r"(?i)\b(password|passwd|pwd|passphrase|secret|client_secret|api[_-]?key|access[_-]?token|"
        r"refresh[_-]?token|auth[_-]?token)\b(\s*[:=]\s*|\s+is\s+)(\"[^\"]*\"|'[^']*'|\S+)"
    ), r"\1\2[REDACTED_SECRET]"),
    ("ssn", re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), "[REDACTED_SSN]"),
    ("credit_card", re.compile(r"\b(?:\d[ -]?){13,16}\b"), "[REDACTED_CARD]"),
]
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PLACEHOLDER_RE = re.compile(r"<EMAIL_\d+>")


def _luhn_ok(digits: str) -> bool:
    nums = [int(d) for d in digits if d.isdigit()]
    if not 13 <= len(nums) <= 16:
        return False
    total = 0
    for i, n in enumerate(reversed(nums)):
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


@dataclass
class RedactionVault:
    """Per-ticket mapping of pseudonymised placeholders back to original values."""

    forward: dict[str, str] = field(default_factory=dict)  # original -> placeholder
    counts: Counter[str] = field(default_factory=Counter)

    def to_dict(self) -> dict[str, Any]:
        return {"forward": dict(self.forward), "counts": dict(self.counts)}

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> RedactionVault:
        data = data or {}
        return cls(forward=dict(data.get("forward", {})), counts=Counter(data.get("counts", {})))

    def _placeholder(self, email: str) -> str:
        key = email.lower()
        if key not in self.forward:
            self.forward[key] = f"<EMAIL_{len(self.forward) + 1}>"
        return self.forward[key]

    def redact(self, text: str) -> str:
        if not text:
            return text
        for name, pattern, repl in _SECRET_PATTERNS:
            if name == "credit_card":
                def _card(m: re.Match[str]) -> str:
                    if _luhn_ok(m.group(0)):
                        self.counts["credit_card"] += 1
                        return "[REDACTED_CARD]"
                    return m.group(0)

                text = pattern.sub(_card, text)
                continue
            text, n = pattern.subn(repl, text)
            if n:
                self.counts[name] += n

        def _email(m: re.Match[str]) -> str:
            self.counts["email"] += 1
            return self._placeholder(m.group(0))

        return _EMAIL_RE.sub(_email, text)

    def redact_obj(self, obj: Any) -> Any:
        """Recursively redact strings in a JSON-like structure (used for audit args)."""
        if isinstance(obj, str):
            return self.redact(obj)
        if isinstance(obj, dict):
            return {k: self.redact_obj(v) for k, v in obj.items()}
        if isinstance(obj, list | tuple):
            return [self.redact_obj(v) for v in obj]
        return obj

    def restore(self, obj: Any) -> Any:
        """Swap pseudonym placeholders back to real values inside approved tool arguments."""
        reverse = {v: k for k, v in self.forward.items()}
        if isinstance(obj, str):
            return _PLACEHOLDER_RE.sub(lambda m: reverse.get(m.group(0), m.group(0)), obj)
        if isinstance(obj, dict):
            return {k: self.restore(v) for k, v in obj.items()}
        if isinstance(obj, list | tuple):
            return [self.restore(v) for v in obj]
        return obj


def sanitize_args(arguments: dict[str, Any]) -> dict[str, Any]:
    """Stateless secret masking for audit records (emails masked, not pseudonymised)."""
    return _mask_placeholders(RedactionVault().redact_obj(arguments))


def _mask_placeholders(obj: Any) -> Any:
    if isinstance(obj, str):
        return _PLACEHOLDER_RE.sub("[REDACTED_EMAIL]", obj)
    if isinstance(obj, dict):
        return {k: _mask_placeholders(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_mask_placeholders(v) for v in obj]
    return obj
