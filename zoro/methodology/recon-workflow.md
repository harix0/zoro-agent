# Recon Workflow

Run stages in order. Keep everything in the engagement workspace, not just the
terminal.

## 0. Detect tooling

Record installed tool versions in `notes/tooling.md`. If a tool is missing,
substitute or note the gap — never invent results.

## 1. Passive

- Subdomains / DNS: `subfinder`, `amass enum -passive`, certificate transparency.
- Historical URLs: `gau`, `waybackurls`.
- Public code / secrets: search org repos, grep for keys, check source maps.
- Cloud naming: bucket/tenant conventions, public storage listings.
- Resolve and dedupe: `dnsx`, then `httpx`.

Output: candidate host list with liveness, status, title, tech.

## 2. Active (in scope + within rate limits)

- Ports/services/versions: `naabu`/`nmap -sV`, banner grab.
- HTTP fingerprint: `httpx -tech-detect -status-code -title -favicon`.
- Virtual hosts and directories: `ffuf`/`gobuster` with target-appropriate wordlists.
- Crawl and JS analysis: `katana`, parse bundles for endpoints, API keys, hidden routes, source maps.
- API surface: OpenAPI/Swagger/GraphQL introspection, `/api`, versioned routes.
- Auth surfaces: login, register, reset, admin, SSO/OAuth callbacks.

## 3. Fingerprint

For each live asset record: stack, framework, versions, auth mechanism,
cookies, security headers, WAF/CDN, and trust relationships. Flag outdated
components and known-CVE candidates (verify version, don't guess).

## 4. Feed the graph

Write results to `attack-graph.md` as assets + edges + candidate paths.
Convert the highest-value candidates into `tasks.md`.

## 5. Rules

- Scope-check every host before sending traffic.
- Respect rate limits; no accidental DoS.
- Deduplicate before scanning — don't re-probe what you already know.
- Save raw output under `notes/` and evidence under `evidence/`.
