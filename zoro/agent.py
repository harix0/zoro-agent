"""LangGraph VAPT loop: plan -> approve -> execute -> ... -> report."""
import json
from pathlib import Path
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from . import llm
from .engagement import Engagement
from .tools import (
    TOOLS,
    RunContext,
    ToolError,
    preview_command,
    run_tool,
    validate_tool_call,
)

PROMPTS = Path(__file__).parent / "prompts"
METHODOLOGY = Path(__file__).parent / "methodology"

SYSTEM_PROMPT = (PROMPTS / "system.md").read_text(encoding="utf-8")
REPORT_GUIDE = (METHODOLOGY / "report-writing.md").read_text(encoding="utf-8")

MAX_OUTPUT_FOR_PROMPT = 4000


class State(TypedDict, total=False):
    target: str
    scope: list
    engagement: str
    engagements_dir: str
    out: str
    cloud: bool
    auto: bool
    max_steps: int
    steps: int
    history: list
    findings: list
    next_action: dict
    finished: bool
    approved: bool
    last_output: str
    stop_reason: str
    report: str


def _extract_json(text):
    """Return the last JSON object in text, or None."""
    decoder = json.JSONDecoder()
    candidates = []
    idx = 0
    while True:
        start = text.find("{", idx)
        if start == -1:
            break
        try:
            obj, end = decoder.raw_decode(text[start:])
        except ValueError:
            idx = start + 1
            continue
        if isinstance(obj, dict):
            candidates.append(obj)
        idx = start + end
    return candidates[-1] if candidates else None


def _parse_action(raw):
    obj = _extract_json(raw or "")
    if obj is None:
        return None, "response did not contain a JSON object"
    if obj.get("done"):
        return {"done": True, "summary": str(obj.get("summary", ""))}, None
    if "tool" not in obj:
        return None, "JSON object must contain 'tool' or 'done'"
    args = obj.get("args", {})
    if not isinstance(args, dict):
        return None, "'args' must be a JSON object"
    return {
        "tool": obj["tool"],
        "args": args,
        "reason": str(obj.get("reason", "")),
    }, None


def _tool_menu():
    lines = []
    for tool in TOOLS.values():
        approval = "approval required" if tool.needs_approval else "read-only"
        lines.append(
            f"- {tool.name}: {tool.description} | args={json.dumps(tool.schema())}"
            f" | {approval}"
        )
    return "\n".join(lines)


def _plan_prompt(state):
    history = state.get("history", [])
    recent = history[-12:]
    history_txt = "\n".join(
        f"- {h['tool']}({json.dumps(h['args'])}) ok={h['ok']} -> {h.get('summary', '')[:160]}"
        for h in recent
    ) or "(none yet)"
    findings = state.get("findings", [])
    findings_txt = json.dumps(findings[-25:], ensure_ascii=False)[:3000]
    last_output = (state.get("last_output") or "(none yet)")[:MAX_OUTPUT_FOR_PROMPT]
    return f"""Engagement: {state.get('engagement')}
Target: {state.get('target')}
In-scope entries: {', '.join(state.get('scope', []))}
Step {state.get('steps', 0) + 1} of {state.get('max_steps', 25)}

Tools available (name: description | args schema | approval):
{_tool_menu()}

Action history (recent):
{history_txt}

Findings so far:
{findings_txt}

Last tool output:
{last_output}

Decide the single next action for this authorized engagement. Prefer the
highest-value unproven lead; do not repeat an action that already failed or
was refused. If the assessment is complete (or no in-scope tool can advance
it), respond with {{"done": true, "summary": "..."}}.
Reply with ONE JSON object and nothing else."""


def _build_report_prompt(state):
    findings = json.dumps(state.get("findings", []), indent=2, ensure_ascii=False)
    history = "\n".join(
        f"- {h['tool']}({json.dumps(h['args'])}) ok={h['ok']} command={h.get('command', '')}"
        for h in state.get("history", [])
    ) or "(no actions)"
    return f"""Write the final Markdown security assessment report for this engagement.

Engagement: {state.get('engagement')}
Target: {state.get('target')}
Scope entries: {', '.join(state.get('scope', []))}
Stop reason: {state.get('stop_reason', 'completed')}

Actions performed:
{history}

Structured findings captured from tools:
{findings}

Notes:
- Separate confirmed findings from observations and candidates that still
  need manual validation. Do not invent evidence or mark anything confirmed
  that was not reproduced.
- Follow the report-writing methodology structure: executive summary, scope
  & methodology, attack narrative, findings, attack-graph summary,
  remediation roadmap, appendix with commands.
- If no vulnerabilities were validated, say so clearly and list what was
  observed and the recommended manual checks.
Return only the Markdown report."""


def _fallback_report(state, reason):
    lines = [
        f"# {state.get('engagement')} — Security Assessment Report",
        "",
        "## Executive summary",
        "",
        f"Automated reconnaissance against `{state.get('target')}` completed.",
        f"Report generator note: {reason}",
        "",
        "No vulnerability was validated by the automated loop; all observations",
        "below require manual verification.",
        "",
        "## Scope & methodology",
        "",
        f"- In-scope entries: {', '.join(state.get('scope', []))}",
        f"- Stop reason: {state.get('stop_reason', 'completed')}",
        "",
        "## Actions performed",
        "",
    ]
    for h in state.get("history", []):
        lines.append(
            f"- `{h.get('command', h['tool'])}` — ok={h['ok']} — {h.get('note', '')}"
        )
    if not state.get("history"):
        lines.append("- (none)")
    lines += ["", "## Structured tool findings", "", "```json",
              json.dumps(state.get("findings", []), indent=2, ensure_ascii=False),
              "```", ""]
    return "\n".join(lines)


def plan(state):
    cap = state.get("max_steps", 25)
    if state.get("steps", 0) >= cap:
        return {
            "next_action": {"done": True, "summary": "Step budget reached."},
            "finished": True,
            "stop_reason": "max_steps reached",
        }
    base = _plan_prompt(state)
    last_error = None
    action = None
    for _ in range(2):
        prompt = base
        if last_error:
            prompt += (
                f"\n\nYour previous reply was invalid: {last_error}."
                " Reply with ONE valid JSON object only."
            )
        try:
            raw = llm.ask(
                prompt,
                system=SYSTEM_PROMPT,
                cloud=state.get("cloud", False),
                max_tokens=800,
            )
        except llm.LLMError as exc:
            return {
                "next_action": {"done": True, "summary": f"LLM unavailable: {exc}"},
                "finished": True,
                "stop_reason": f"LLM error: {exc}",
            }
        parsed, error = _parse_action(raw)
        if parsed is None:
            last_error = error
            continue
        if parsed.get("done"):
            return {
                "next_action": parsed,
                "finished": True,
                "stop_reason": "model finished",
            }
        try:
            validate_tool_call(parsed["tool"], parsed["args"])
        except ToolError as exc:
            last_error = str(exc)
            continue
        action = parsed
        break
    if action is None:
        return {
            "next_action": {"done": True, "summary": last_error or "invalid action"},
            "finished": True,
            "stop_reason": f"invalid model action: {last_error}",
        }
    return {"next_action": action, "finished": False}


def after_plan(state):
    return "report" if state.get("finished") else "approve"


def approve(state):
    action = state["next_action"]
    tool = TOOLS[action["tool"]]
    if not tool.needs_approval or state.get("auto"):
        return {"approved": True}
    cmd = preview_command(action["tool"], action["args"])
    reason = action.get("reason", "")
    suffix = f" ({reason})" if reason else ""
    try:
        answer = input(f"Run '{cmd}'?{suffix} [y/N] ")
    except EOFError:
        answer = ""
    if answer.strip().lower() == "y":
        return {"approved": True}
    return {
        "approved": False,
        "stop_reason": "action not approved by operator",
    }


def after_approve(state):
    return "execute" if state.get("approved") else END


def execute(state):
    action = state["next_action"]
    eng = Engagement(state["engagement"], state.get("engagements_dir", "engagements"))
    ctx = RunContext(
        scope=state.get("scope", []),
        engagement=eng,
        auto=state.get("auto", False),
    )
    result = run_tool(action["tool"], action["args"], ctx)
    step = state.get("steps", 0) + 1
    note_stem = f"{step:02d}-{action['tool']}"
    eng.save_note(
        note_stem,
        f"command: {result['command']}\nok: {result['ok']}\n\n{result['output']}\n",
    )
    eng.log_action({
        "step": step,
        "tool": action["tool"],
        "args": action["args"],
        "command": result["command"],
        "reason": action.get("reason", ""),
        "approved": bool(state.get("approved")),
        "auto": bool(state.get("auto")),
        "ok": result["ok"],
        "findings": len(result.get("findings", [])),
        "note": note_stem,
    })
    history = list(state.get("history", []))
    summary = " ".join(result["output"].split())[:280]
    history.append({
        "tool": action["tool"],
        "args": action["args"],
        "ok": result["ok"],
        "command": result["command"],
        "note": note_stem,
        "summary": summary,
    })
    findings = list(state.get("findings", [])) + result.get("findings", [])
    return {
        "history": history,
        "findings": findings,
        "last_output": result["output"][:MAX_OUTPUT_FOR_PROMPT],
        "steps": step,
    }


def after_execute(state):
    if state.get("steps", 0) >= state.get("max_steps", 25):
        return "report"
    return "plan"


def report(state):
    eng = Engagement(state["engagement"], state.get("engagements_dir", "engagements"))
    prompt = _build_report_prompt(state)
    system = SYSTEM_PROMPT + "\n\n" + REPORT_GUIDE
    try:
        text = llm.ask(
            prompt,
            system=system,
            cloud=state.get("cloud", False),
            max_tokens=3000,
        )
    except llm.LLMError as exc:
        text = _fallback_report(state, f"LLM unavailable: {exc}")
    if not text or not text.strip():
        text = _fallback_report(state, "model returned an empty report")
    eng.write_report(text, out_path=state.get("out"))
    return {"report": text}


def build():
    g = StateGraph(State)
    for node in (plan, approve, execute, report):
        g.add_node(node.__name__, node)
    g.add_edge(START, "plan")
    g.add_conditional_edges("plan", after_plan, ["approve", "report"])
    g.add_conditional_edges("approve", after_approve, ["execute", END])
    g.add_conditional_edges("execute", after_execute, ["plan", "report"])
    g.add_edge("report", END)
    return g.compile()


def run(initial_state, on_update=None):
    """Run the graph, returning merged state; call on_update after each node."""
    state = dict(initial_state)
    for update in build().stream(dict(initial_state)):
        for _node, changes in update.items():
            if isinstance(changes, dict):
                state.update(changes)
                if on_update:
                    on_update(state)
    return state
