"""Provider-agnostic structured-output LLM client (LiteLLM) with a deterministic mock mode.

Every agent asks for a Pydantic model. In ``MOCK_LLM`` mode the agent's own deterministic
policy produces the model (zero cost, fully reproducible), while prompt token counts are
still measured so token-optimisation metrics remain meaningful.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ValidationError

from responder.config import Settings
from responder.errors import LLMResponseError
from responder.observability import get_logger
from responder.optimization.token_budget import get_token_counter

log = get_logger("agents.llm")
M = TypeVar("M", bound=BaseModel)
_JSON_BLOCK_RE = re.compile(r"\{.*\}", re.S)


@dataclass
class LLMResult(Generic[M]):
    value: M
    prompt_tokens: int
    completion_tokens: int
    latency_ms: float
    model: str
    mocked: bool

    def usage(self) -> dict[str, Any]:
        return {"model": self.model, "mocked": self.mocked, "prompt_tokens": self.prompt_tokens,
                "completion_tokens": self.completion_tokens, "latency_ms": round(self.latency_ms, 1)}


def _extract_json(text: str) -> str:
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    match = _JSON_BLOCK_RE.search(text)
    if not match:
        raise LLMResponseError("no JSON object in model output")
    return match.group(0)


class LLMClient:
    def __init__(self, settings: Settings) -> None:
        self._s = settings
        self._counter = get_token_counter(settings.tokenizer_encoding)

    @property
    def mocked(self) -> bool:
        return self._s.mock_llm

    def _api_key(self) -> str | None:
        model = self._s.llm_model.lower()
        secret = None
        if model.startswith("anthropic/") or model.startswith("claude"):
            secret = self._s.anthropic_api_key
        elif model.startswith("openai/") or model.startswith("gpt"):
            secret = self._s.openai_api_key
        elif model.startswith("gemini/"):
            secret = self._s.gemini_api_key
        return secret.get_secret_value() if secret else None

    async def structured(
        self,
        *,
        agent: str,
        system: str,
        user: str,
        schema: type[M],
        mock: Callable[[], M],
    ) -> LLMResult[M]:
        started = time.perf_counter()
        prompt_tokens = self._counter.count(system) + self._counter.count(user)
        if self._s.mock_llm:
            value = mock()
            completion = self._counter.count(value.model_dump_json())
            log.info("llm_mock_call", agent=agent, prompt_tokens=prompt_tokens, completion_tokens=completion)
            return LLMResult(value, prompt_tokens, completion, (time.perf_counter() - started) * 1000,
                             "mock", True)
        return await self._call(agent, system, user, schema, started)

    async def _call(self, agent: str, system: str, user: str, schema: type[M], started: float) -> LLMResult[M]:
        import litellm  # imported lazily: heavy, and unused in mock mode

        schema_json = json.dumps(schema.model_json_schema(), separators=(",", ":"))
        messages: list[dict[str, str]] = [
            {"role": "system", "content": f"{system}\n\nRespond with ONE JSON object only, no prose, "
                                          f"conforming to this JSON schema:\n{schema_json}"},
            {"role": "user", "content": user},
        ]
        kwargs: dict[str, Any] = {
            "model": self._s.llm_model,
            "messages": messages,
            "max_tokens": self._s.llm_max_tokens,
            "timeout": self._s.llm_timeout_seconds,
            "num_retries": 2,
        }
        if self._s.llm_temperature is not None:
            kwargs["temperature"] = self._s.llm_temperature
        if key := self._api_key():
            kwargs["api_key"] = key

        prompt_tokens = completion_tokens = 0
        last_error: Exception | None = None
        for attempt in range(2):
            response = await litellm.acompletion(**kwargs)
            usage = getattr(response, "usage", None)
            prompt_tokens += getattr(usage, "prompt_tokens", 0) or 0
            completion_tokens += getattr(usage, "completion_tokens", 0) or 0
            content = response.choices[0].message.content or ""
            try:
                value = schema.model_validate_json(_extract_json(content))
                log.info("llm_call", agent=agent, model=self._s.llm_model, attempt=attempt + 1,
                         prompt_tokens=prompt_tokens, completion_tokens=completion_tokens)
                return LLMResult(value, prompt_tokens, completion_tokens,
                                 (time.perf_counter() - started) * 1000, self._s.llm_model, False)
            except (ValidationError, LLMResponseError) as exc:
                last_error = exc
                log.warning("llm_output_invalid", agent=agent, attempt=attempt + 1, error=str(exc)[:300])
                messages.extend([
                    {"role": "assistant", "content": content[:4000]},
                    {"role": "user", "content": f"That output was invalid: {str(exc)[:500]}. "
                                                f"Return only the corrected JSON object."},
                ])
        raise LLMResponseError(f"{agent}: model output failed validation twice: {last_error}")
