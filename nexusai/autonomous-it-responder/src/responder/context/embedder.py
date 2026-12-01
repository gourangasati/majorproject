"""Deterministic, dependency-free text embedder (signed feature hashing over word uni/bi-grams).

Runs fully offline with zero model downloads, which keeps the stack `docker compose up`-able
anywhere. Sub-linear TF weighting + L2 normalisation make cosine similarity meaningful for
short-to-medium runbook sections. Swap for a neural embedder by implementing ``embed``.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.\-]*[a-z0-9]|[a-z0-9]")
_STOPWORDS = frozenset(
    "a an and are as at be by for from has have in is it its of on or that the this to was were "
    "will with not no do does if then than so such can may must should when which who whom".split()
)


class HashingEmbedder:
    def __init__(self, dim: int = 512) -> None:
        self.dim = dim

    @staticmethod
    def tokens(text: str) -> list[str]:
        words = [w for w in _TOKEN_RE.findall(text.lower()) if w not in _STOPWORDS]
        # light stemming so "lockout"/"lockouts", "revoke"/"revoked" collide
        stemmed = [re.sub(r"(ing|ed|es|s)$", "", w) if len(w) > 4 else w for w in words]
        return stemmed + [f"{a}__{b}" for a, b in zip(stemmed, stemmed[1:], strict=False)]

    def _slot(self, feature: str) -> tuple[int, float]:
        digest = hashlib.blake2b(feature.encode(), digest_size=8).digest()
        value = int.from_bytes(digest, "little")
        return value % self.dim, (1.0 if (value >> 63) & 1 else -1.0)

    def embed(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        for feature, count in Counter(self.tokens(text)).items():
            idx, sign = self._slot(feature)
            weight = 1.0 + math.log(count)
            if "__" in feature:
                weight *= 0.7
            vec[idx] += sign * weight
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]
