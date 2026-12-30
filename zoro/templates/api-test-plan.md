# API VAPT Test Plan

> **Planning artifact.** Execute only against an authorized environment with
> designated test identities. No DoS, no real customer data, no production
> state-changes, no metadata/internal-infra access.

## Phase 0 — Scope & authorization gate

- [ ] Written authorization referencing the exact hosts in scope
- [ ] Named authorizing contact + emergency stop contact
- [ ] Rules of engagement: allowed/prohibited techniques, window, rate limits
- [ ] Designated test accounts and non-production environment
- [ ] Data-handling constraints for any test data
- [ ] Confirm: **state-changing tests require explicit approval**

## Phase 1 — Architecture & discovery

- Map the roles, flows, and endpoints before testing.
- Identify every endpoint's direction and trust boundary.
- Collect OpenAPI/Swagger/docs if published; otherwise derive schemas from
  authorized test traffic.
- Record auth mechanism per endpoint: mTLS, JWS/JWE, OAuth, API key, session.

**Deliverable:** completed `endpoint-inventory.md`.

## Phase 2 — Authentication

- Missing / invalid / expired / malformed token handling
- JWT: `alg` confusion, `kid` injection, `iss`/`aud`/`exp`/`nbf` enforcement
- Signature verification; rejection of unsigned tokens
- API key validation and leakage in errors/JS/docs
- Session/token fixation and reuse; refresh handling
- Callback endpoints: are they authenticated at all? signature + replay?

## Phase 3 — Authorization (highest priority)

- Horizontal access (IDOR / BOLA) across test accounts
- Vertical access (BFLA) to admin/privileged functions
- Tenant isolation checks
- Object ownership enforcement on every verb (read/write/delete)

## Phase 4 — Input handling

- Injection (SQL/NoSQL/command/LDAP/expression/template)
- XXE / SSRF / path traversal / file upload abuse
- Mass assignment / unsafe deserialization

## Phase 5 — Logic & resilience

- Business logic flaws, race conditions, replay, payment/credit abuse
- Rate limiting and brute-force protections (within RoE)
- Error handling and information leakage

## Phase 6 — Validation & reporting

- Reproduce every candidate with minimal steps and capture evidence.
- Rule out false positives with control requests.
- Assign CVSS/CWE/OWASP/ATT&CK and write the final report.
