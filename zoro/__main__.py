import argparse
import re
import sys

from .agent import run
from .engagement import Engagement
from .scope import in_scope, load_scope


def _default_name(target):
    return re.sub(r"[^a-z0-9._-]+", "-", target.lower()).strip("-") or "default"


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="zoro",
        description="Zoro — scope-gated VAPT agent (recon -> validate -> report).",
    )
    p.add_argument("target", help="In-scope IP or exact hostname")
    p.add_argument("--scope", default="scope.txt",
                   help="Scope file (one IP, CIDR or exact hostname per line)")
    p.add_argument("--engagement", default=None,
                   help="Engagement workspace name (default: derived from target)")
    p.add_argument("--engagements-dir", default="engagements",
                   help="Directory holding engagement workspaces")
    p.add_argument("--cloud", action="store_true",
                   help="Send prompts/tool output to the Claude API (opt-in)")
    p.add_argument("--auto", action="store_true",
                   help="Auto-approve required actions (still logged and scope-gated)")
    p.add_argument("--max-steps", type=int, default=25,
                   help="Hard cap on tool actions (default: 25)")
    p.add_argument("--out", default="report.md",
                   help="Report path (also saved in the engagement workspace)")
    p.add_argument("--resume", action="store_true",
                   help="Resume from the engagement's saved state")
    a = p.parse_args(argv)

    try:
        scope = load_scope(a.scope)
    except OSError as exc:
        sys.exit(f"Refused: cannot read scope file: {exc}")
    if not in_scope(a.target, scope):
        sys.exit(f"Refused: {a.target} is not in {a.scope}")

    name = a.engagement or _default_name(a.target)
    eng = Engagement(name, a.engagements_dir)

    if a.resume:
        saved = eng.load_state()
        if not saved:
            sys.exit(f"No saved state for engagement {eng.name!r}")
        state = saved
        if not in_scope(a.target, scope):
            sys.exit(f"Refused: {a.target} is not in {a.scope}")
        state.update({
            "target": a.target,
            "scope": scope,
            "engagement": eng.name,
            "engagements_dir": a.engagements_dir,
            "out": a.out,
            "cloud": a.cloud,
            "auto": a.auto,
            "max_steps": a.max_steps,
            "finished": False,
            "approved": False,
            "last_output": state.get("last_output", ""),
        })
        print(f"Resuming engagement {eng.name} at step {state.get('steps', 0)}")
    else:
        eng.create(scope_targets=scope)
        state = {
            "target": a.target,
            "scope": scope,
            "engagement": eng.name,
            "engagements_dir": a.engagements_dir,
            "out": a.out,
            "cloud": a.cloud,
            "auto": a.auto,
            "max_steps": a.max_steps,
            "steps": 0,
            "history": [],
            "findings": [],
        }

    print(f"Engagement: {eng.name} | target: {a.target} | workspace: {eng.dir}")

    printed_steps = 0
    last_plan = None

    def on_update(current):
        nonlocal printed_steps, last_plan
        act = current.get("next_action") or {}
        if act.get("tool") and act != last_plan:
            last_plan = act
            print(f"[plan] {act['tool']}({act['args']})")
        history = current.get("history", [])
        if len(history) > printed_steps:
            printed_steps = len(history)
            last = history[-1]
            status = "ok" if last["ok"] else "error"
            print(f"[execute] {last['command']} -> {status}")
        eng.save_state(current)

    try:
        result = run(state, on_update=on_update)
    except KeyboardInterrupt:
        eng.save_state(state)
        sys.exit("Interrupted — state saved.")

    if "report" not in result:
        print(f"Stopped: {result.get('stop_reason', 'scan not approved')}")
        sys.exit(1)

    eng.save_state(result)
    print(f"Actions: {result.get('steps', 0)} | findings: {len(result.get('findings', []))}")
    print(f"Report written to {result.get('out', a.out)} and {eng.dir / 'report.md'}")


if __name__ == "__main__":
    main()
