# Engagement Scope & Workspace

Use this before any active testing and whenever you resume an engagement.

## 1. Create the workspace

```
engagements/<engagement>/
  scope.md
  tasks.md
  attack-graph.md
  notes/
  evidence/
  findings/
  report.md
```

Engagement name: short, lowercase, kebab-case (e.g. `acme-q1-2026`).

## 2. scope.md template

```markdown
# Engagement: <name>

## Authorization
- Client / owner:
- Authorizing contact:
- Authorization reference (SOW / ticket / bug-bounty URL):
- Start / end (with timezone):

## In scope
- Domain(s):
- Hosts / IP ranges:
- Applications / repos:
- Cloud accounts / tenants:
- Identities / test accounts:

## Out of scope
- ...

## Rules of engagement
- Permitted techniques:
- Prohibited techniques (e.g. DoS, social engineering, physical, persistence):
- Rate limits / testing window:
- Data-handling constraints:
- Stop / emergency contact:

## Notes
- Credentials location (never inline real secrets):
```

## 3. Validate before you test

Hard-stop conditions — ask the operator, do not proceed:

- No scope file, or targets are vague ("the app").
- Authorization reference missing or expired.
- A discovered asset is not clearly in scope.
- A planned technique is prohibited by the RoE.

The harness also enforces the machine-readable `scope.txt` on every tool call.

## 4. tasks.md (living priority queue)

```markdown
# Tasks

## P0 — Critical paths
- [ ] <task> — <asset> — <why it matters>

## P1 — High
## P2 — Medium
## P3 — Low / info
## Blocked
- <task> — blocked by <what / who>
## Done
- [x] <task> — <finding id / outcome>
```

Re-rank after every discovery. Move exhausted or disproven items to Done.

## 5. attack-graph.md

Track assets and trust edges, not just a flat list:

```markdown
## Assets
- host:port — service/version — auth required? — owner — notes

## Edges
- A -> B: <relationship, e.g. "A's SSRF can reach B's metadata endpoint">
- token X issued by A is accepted by B

## Candidate paths
1. <entry> -> <step> -> <impact>  (status: testing / confirmed / dead)
```

## 6. Resuming

On resume: read `scope.md`, then the top of `tasks.md`, then
`attack-graph.md`, then list `findings/`. Summarize state and the top three
paths, then continue the highest-value open task.
