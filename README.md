# Zoro Agent

An autonomous, scope-gated VAPT agent built with LangGraph. Local Ollama model
by default; Claude API only when explicitly enabled. Includes the Zoro
operating doctrine, methodology playbooks and engagement templates.

## Authorised use only

Scan only systems you own or have written permission to test. Scope is
enforced by the harness on every tool call (`scope.txt`), not just by prompt.

## How it works

```
plan -> approve -> execute -> plan -> ... -> report
```

1. **Scope gate** — target must be in `scope.txt` (IP, CIDR, or exact hostname).
2. **Plan** — the model reads the Zoro doctrine, recent history, findings and
   the tool menu, then replies with one JSON action:
   `{"tool": "...", "args": {...}, "reason": "..."}` or `{"done": true, ...}`.
3. **Approve** — intrusive tools (nmap) require an operator `y`; read-only tools
   (`dns_lookup`, `http_headers`, `tls_info`) run directly. `--auto` skips the
   prompt for unattended labs (still logged and scope-gated).
4. **Execute** — the selected scope-gated tool runs. Raw output is saved under
   `engagements/<name>/notes/`, every action is appended to `notes/run.log`.
5. **Report** — the model writes a Markdown report following the
   `report-writing` methodology to the workspace and `--out`.

The model never writes shell commands or flags. It only picks a tool name and
JSON args from a fixed registry; scope checks, timeouts and command
construction live in `zoro/tools.py`.

## Tools (current)

| Tool | Scope-gated action | Approval |
|------|--------------------|----------|
| `nmap_quick` | `nmap -sT --top-ports 100 <target>` | yes |
| `nmap_services` | `nmap -sT -sV --top-ports 1000 <target>` | yes |
| `nmap_safe` | `nmap -sT -sV --top-ports 100 --script safe <target>` | yes |
| `dns_lookup` | resolve in-scope hostname | no |
| `http_headers` | read-only HTTP GET (status, title, headers, 64KB body) | no |
| `tls_info` | TLS handshake + certificate inspection (default 443) | no |

## Setup

Requires Python 3.10+, nmap, and Ollama.

    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    ollama pull qwen2.5-coder:7b
    cp scope.example.txt scope.txt

## Usage

    python -m zoro 127.0.0.1
    export ANTHROPIC_API_KEY=your-key
    python -m zoro 127.0.0.1 --cloud
    python -m zoro 127.0.0.1 --engagement lab-2026 --auto --max-steps 30
    python -m zoro 127.0.0.1 --engagement lab-2026 --resume

Options:
- `--scope PATH` — scope file (default `scope.txt`)
- `--engagement NAME` — workspace name (default derived from target)
- `--engagements-dir DIR` — workspace root (default `engagements`)
- `--cloud` — send prompts and tool output to the Claude API (opt-in)
- `--auto` — auto-approve tools that normally need approval
- `--max-steps N` — hard cap on tool actions (default 25)
- `--out PATH` — report path (default `report.md`)
- `--resume` — continue from the engagement's saved `state.json`

`--cloud` sends scan output to Anthropic. Check that your engagement allows
this.

Environment variables: `ZORO_LOCAL_MODEL` (default `qwen2.5-coder:7b`),
`OLLAMA_URL` (default `http://localhost:11434`), `ZORO_CLAUDE_MODEL` (default
`claude-sonnet-4-5`), `ANTHROPIC_API_KEY`.

## Engagement workspace

    engagements/<name>/
      scope.md          # authorization, targets, exclusions, RoE
      tasks.md          # living priority queue
      attack-graph.md   # assets -> services -> findings -> trust edges
      notes/            # raw tool output + run.log (JSONL audit log)
      evidence/         # captures / PoCs
      findings/         # validated findings
      state.json        # saved loop state for --resume
      report.md         # final deliverable

## Doctrine & methodology

- `zoro/prompts/system.md` — Zoro operating doctrine (JSON action protocol +
  scope gate hard rule)
- `zoro/methodology/engagement-scope.md`
- `zoro/methodology/recon-workflow.md`
- `zoro/methodology/finding-validation.md`
- `zoro/methodology/report-writing.md`
- `zoro/templates/` — `scope.md.template`, `api-test-plan.md`,
  `endpoint-inventory.md`

## Tests

    python -m pytest

## Limitations

- Automated checks are recon-grade; confirm findings manually and use the
  `finding-validation` methodology before reporting.
- Hostnames are matched by exact name in `scope.txt`; confirm what they
  resolve to.
- Model-written reports need manual verification.
- Current toolset is network/service recon (nmap, DNS, HTTP headers, TLS).
  Web/API exploitation tools can be added as scope-gated entries in
  `zoro/tools.py`.

## Roadmap

- Web/API checks (path probing, OpenAPI/GraphQL discovery, TLS grading)
- Pluggable tool modules + per-engagement RoE permission flags
- Run logs for audit (already JSONL in `notes/run.log`)
- Report templates (templates included)
