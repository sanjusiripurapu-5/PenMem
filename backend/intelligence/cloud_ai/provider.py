from __future__ import annotations

import json
from typing import Any

import httpx

from backend.intelligence.local_ai.ollama_client import MODE_INSTRUCTIONS, SYSTEM_PROMPT
from backend.security.redaction.service import redact_text


class CloudProviderAdapter:
    """Opt-in sanitized cloud inference adapter using an HTTPS OpenAI-compatible chat endpoint."""

    def __init__(self, endpoint_url: str, api_key: str, model: str) -> None:
        cleaned = endpoint_url.strip().rstrip("/")
        if not cleaned.lower().startswith("https://"):
            raise ValueError("Cloud AI provider endpoint must use HTTPS.")
        self.endpoint_url = cleaned
        self.api_key = api_key
        self.model = model

    async def ask(self, question: str, bounded_context_text: str, *, mode: str = "engagement_analyst") -> dict[str, Any]:
        sanitized_question = redact_text(question).text
        sanitized_ctx = redact_text(bounded_context_text).text
        mode_hint = MODE_INSTRUCTIONS.get(mode, MODE_INSTRUCTIONS["engagement_analyst"])
        payload = {
            "model": self.model,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": f"{SYSTEM_PROMPT}\n{mode_hint}"},
                {
                    "role": "user",
                    "content": f"{sanitized_ctx}\n\nUSER QUESTION: {sanitized_question}",
                },
            ],
        }
        headers = {"Authorization": f"Bearer {self.api_key}"}
        async with httpx.AsyncClient(timeout=45.0) as client:
            resp = await client.post(f"{self.endpoint_url}/chat/completions", json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
            return json.loads(content)
