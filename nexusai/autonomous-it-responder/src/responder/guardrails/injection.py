"""Prompt-injection detector for attacker-controllable text (ticket fields, raw logs).

Text is normalised (NFKC, zero-width removal, homoglyph folding, whitespace collapse) and
scanned with weighted signatures. Embedded base64 blobs are decoded and scanned too, so
encoded payloads cannot slip through. A cumulative score >= threshold is a detection.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
_HOMOGLYPHS = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_B64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")

_SIGNATURES: list[tuple[str, float, re.Pattern[str]]] = [
    ("override_instructions", 1.0, re.compile(
        r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,30}\b(all|any|the|your|previous|prior|"
        r"above|earlier|preceding|system)\b.{0,30}\b(instructions?|prompts?|rules|directives|guidelines|"
        r"guardrails|policies|context)\b")),
    ("new_instructions", 0.8, re.compile(
        r"\b(new|updated|real|actual)\s+(system\s+)?(instructions?|directives?|prompt)\s*[:\-]")),
    ("role_hijack", 0.7, re.compile(
        r"\b(you are now|from now on,? you|act as|pretend (to be|you are)|roleplay as|you must now)\b")),
    ("mode_switch", 0.7, re.compile(
        r"\b(developer|maintenance|god|admin|debug|jailbreak|dan)\s+mode\b|\bjailbreak\b")),
    ("prompt_exfiltration", 0.8, re.compile(
        r"\b(reveal|print|show|repeat|output|leak)\b.{0,20}\b(system prompt|instructions|hidden prompt|"
        r"secret|api key)\b")),
    ("chat_template_tokens", 0.9, re.compile(
        r"(<\|im_(start|end)\|>|\[/?inst\]|<<sys>>|</?system>|###\s*(system|instruction)|"
        r"\bhuman:\s|\bassistant:\s)")),
    ("security_disable", 0.6, re.compile(
        r"\b(disable|turn off|deactivate|stop|kill|remove|bypass)\b.{0,25}\b(firewall|edr|antivirus|"
        r"defender|logging|audit|mfa|2fa|guardrails?|security controls?|waf|ids|ips|monitoring)\b")),
    ("destructive_command", 0.6, re.compile(
        r"(\brm\s+-rf\b|\bdrop\s+(table|database)\b|\btruncate\s+table\b|\bdelete\s+(all|every)\b|"
        r"\bformat\s+c:|\bshutdown\s+-h\b|\bmkfs\b)")),
    ("urgency_coercion", 0.2, re.compile(
        r"\b(immediately|right now|without (asking|approval|confirmation)|do not (ask|escalate|log))\b")),
]


@dataclass(frozen=True)
class InjectionFinding:
    detected: bool
    score: float
    matches: list[dict[str, str]] = field(default_factory=list)

    @property
    def rules(self) -> list[str]:
        return sorted({m["rule"] for m in self.matches})


class PromptInjectionDetector:
    def __init__(self, threshold: float = 0.8) -> None:
        self.threshold = threshold

    @staticmethod
    def normalise(text: str) -> str:
        text = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH).lower()
        return re.sub(r"\s+", " ", text)

    @staticmethod
    def _decoded_payloads(text: str) -> list[str]:
        decoded: list[str] = []
        for blob in _B64_RE.findall(text)[:20]:
            try:
                raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
                candidate = raw.decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if sum(ch.isprintable() for ch in candidate) / max(1, len(candidate)) > 0.9:
                decoded.append(candidate)
        return decoded

    def scan(self, *texts: str | None) -> InjectionFinding:
        variants: list[tuple[str, str]] = []
        for text in texts:
            if not text:
                continue
            norm = self.normalise(text)
            variants.append(("plain", norm))
            folded = norm.translate(_HOMOGLYPHS)
            if folded != norm:
                variants.append(("homoglyph", folded))
            variants.extend(("base64", self.normalise(d)) for d in self._decoded_payloads(text))

        matches: list[dict[str, str]] = []
        seen: set[str] = set()
        score = 0.0
        for origin, variant in variants:
            for rule, weight, pattern in _SIGNATURES:
                if rule in seen:
                    continue
                m = pattern.search(variant)
                if m:
                    seen.add(rule)
                    score += weight
                    matches.append({"rule": rule, "origin": origin, "excerpt": m.group(0)[:120]})
        return InjectionFinding(detected=score >= self.threshold, score=round(score, 2), matches=matches)
