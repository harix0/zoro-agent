import argparse
import sys

from .agent import build
from .scope import in_scope, load_scope


def main():
    p = argparse.ArgumentParser(prog="zoro")
    p.add_argument("target")
    p.add_argument("--scope", default="scope.txt")
    p.add_argument("--cloud", action="store_true",
                   help="send scan output to the Claude API for the report")
    p.add_argument("--out", default="report.md")
    a = p.parse_args()
    if not in_scope(a.target, load_scope(a.scope)):
        sys.exit(f"Refused: {a.target} is not in {a.scope}")
    state = build().invoke({"target": a.target, "cloud": a.cloud})
    if "report" not in state:
        sys.exit("Scan not approved.")
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(state["report"])
    print(f"Report written to {a.out}")


if __name__ == "__main__":
    main()
