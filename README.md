# Zoro Agent

An early-stage, human-approved reconnaissance pipeline built with LangGraph, a local Ollama model and, optionally, the Claude API.

## Authorised use only
Scan only systems you own or have written permission to test.

## How it works
1. The target is checked against `scope.txt`.
2. The local model picks one of two fixed nmap profiles.
3. You approve the exact command.
4. The model drafts a Markdown report. It stays local unless you pass `--cloud`.

## Setup
Requires Python 3.10+, nmap and Ollama.

    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    ollama pull qwen2.5-coder:7b
    cp scope.example.txt scope.txt

## Usage

    python -m zoro 127.0.0.1
    export ANTHROPIC_API_KEY=your-key
    python -m zoro 127.0.0.1 --cloud

`--cloud` sends the scan output to Anthropic. Check that your engagement allows this.

## Tests

    python -m pytest

## Limitations
Recon only. Hostnames are matched by name, so confirm what they resolve to. Model-written reports need manual verification.

## Roadmap
- Web header and TLS checks
- Run logs for audit
- Report templates
