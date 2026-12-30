"""Local model by default. Claude only when explicitly enabled."""
import os

import requests


class LLMError(RuntimeError):
    pass


def ask(prompt, system=None, cloud=False, max_tokens=2000):
    if cloud:
        try:
            import anthropic
        except ImportError as exc:
            raise LLMError("anthropic package is not installed") from exc
        try:
            client = anthropic.Anthropic()
            msg = client.messages.create(
                model=os.getenv("ZORO_CLAUDE_MODEL", "claude-sonnet-4-5"),
                max_tokens=max_tokens,
                system=system or "",
                messages=[{"role": "user", "content": prompt}],
            )
        except Exception as exc:
            raise LLMError(f"Claude API error: {exc}") from exc
        return "".join(b.text for b in msg.content if b.type == "text")

    payload = {
        "model": os.getenv("ZORO_LOCAL_MODEL", "qwen2.5-coder:7b"),
        "prompt": prompt,
        "stream": False,
    }
    if system:
        payload["system"] = system
    try:
        r = requests.post(
            os.getenv("OLLAMA_URL", "http://localhost:11434") + "/api/generate",
            json=payload,
            timeout=600,
        )
        r.raise_for_status()
        return r.json()["response"]
    except (requests.RequestException, KeyError, ValueError) as exc:
        raise LLMError(f"Local model error (is Ollama running?): {exc}") from exc
