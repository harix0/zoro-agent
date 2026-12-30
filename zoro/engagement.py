"""Per-engagement workspace: scope, tasks, notes, evidence, findings, report."""
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

TEMPLATES = Path(__file__).parent / "templates"

SUBDIRS = ("notes", "evidence", "findings")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_name(name):
    cleaned = re.sub(r"[^a-z0-9._-]+", "-", name.lower()).strip("-")
    return cleaned or "default"


class Engagement:
    def __init__(self, name, root="engagements"):
        self.name = _safe_name(name)
        self.dir = Path(root) / self.name
        for sub in SUBDIRS:
            (self.dir / sub).mkdir(parents=True, exist_ok=True)

    def create(self, scope_path=None, scope_targets=None):
        for sub in SUBDIRS:
            (self.dir / sub).mkdir(parents=True, exist_ok=True)
        if not (self.dir / "scope.md").exists():
            template = (TEMPLATES / "scope.md.template").read_text(encoding="utf-8")
            targets = "\n".join(f"  - {t}" for t in (scope_targets or []))
            body = template.replace("# Engagement: <name>", f"# Engagement: {self.name}")
            body = body.replace(
                "- Public base URL(s):",
                "- Public base URL(s):\n" + (targets or "  - (see scope file)"),
            )
            (self.dir / "scope.md").write_text(body, encoding="utf-8")
        if not (self.dir / "tasks.md").exists():
            (self.dir / "tasks.md").write_text(
                "# Tasks\n\n## P0 — Critical paths\n## P1 — High\n"
                "## P2 — Medium\n## P3 — Low / info\n## Blocked\n## Done\n",
                encoding="utf-8",
            )
        if not (self.dir / "attack-graph.md").exists():
            (self.dir / "attack-graph.md").write_text(
                "# Attack Graph\n\n## Assets\n## Edges\n## Candidate paths\n",
                encoding="utf-8",
            )
        return self

    # --- notes / evidence / findings -------------------------------------
    def save_note(self, stem, text):
        path = self.dir / "notes" / f"{stem}.txt"
        path.write_text(text, encoding="utf-8")
        return path

    def save_evidence(self, finding_id, filename, text):
        d = self.dir / "evidence" / _safe_name(finding_id)
        d.mkdir(parents=True, exist_ok=True)
        path = d / filename
        path.write_text(text, encoding="utf-8")
        return path

    def log_action(self, entry):
        entry = {"ts": _now(), **entry}
        with (self.dir / "notes" / "run.log").open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def write_report(self, text, out_path=None):
        path = self.dir / "report.md"
        path.write_text(text, encoding="utf-8")
        if out_path and Path(out_path) != path:
            Path(out_path).write_text(text, encoding="utf-8")
        return path

    # --- persisted state for resume --------------------------------------
    def save_state(self, state):
        (self.dir / "state.json").write_text(
            json.dumps(state, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )

    def load_state(self):
        path = self.dir / "state.json"
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))


def find_templates():
    return sorted(TEMPLATES.glob("*"))


def copy_template(name, dest):
    src = TEMPLATES / name
    if not src.exists():
        raise FileNotFoundError(f"Unknown template: {name}")
    shutil.copyfile(src, dest)
    return dest
