"""Local model by default. Claude only when explicitly enabled."""
import os

import requests


def ask(prompt, cloud=False):
    if cloud:
        import anthropic

        msg = anthropic.Anthropic().messages.create(
            model=os.getenv("ZORO_CLAUDE_MODEL", "claude-sonnet-5-6"),
            max_tokens=2000,
            messages=[{"role": "user", "content": prompt}],
        )
        return "".join(b.text for b in msg.content if b.type == "text")
    r = requests.post(
        os.getenv("OLLAMA_URL", "http://localhost:11434") + "/api/generate",
        json={"model": os.getenv("ZORO_LOCAL_MODEL", "qwen2.5-coder:7b"),
              "prompt": prompt, "stream": False},
        timeout=600,
    )
    r.raise_for_status()
    return r.json()["response"]
