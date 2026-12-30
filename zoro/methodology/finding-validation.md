# Finding Validation

A candidate is not a finding until it is reproduced and its impact is
demonstrated.

## 1. Reproduce cleanly

- Start from a fresh state (new session, cleared cookies, reset test account).
- Write the minimal request/command sequence that triggers the issue.
- Run it twice; confirm the behavior is deterministic (or characterize the race/flakiness).

## 2. Rule out false positives

Ask and record:

- Is it a client-side illusion (dev tools only, no server effect)?
- Is it expected behavior for a privileged/admin context?
- Is the "sensitive" data actually test data or already public?
- Does the response change with a control request (valid vs invalid input)?
- Is a WAF/proxy faking a success/error?
- Does authorization actually differ between two accounts, or did I reuse the same token?
- For injection: is the payload reflected but not executed? is the DB error generic?

Use a control: same request with a benign value, and a second user/role where
relevant.

## 3. Capture evidence

Store under `evidence/<finding-id>/`:

- Raw HTTP request + response (or command + output), with timestamps.
- Screenshots for UI-impacting issues.
- PoC script or `curl` reproduction.
- The exact target, account, and role used.
- Redact secrets/PII not needed to prove impact.

## 4. Establish impact

- What data or capability does this actually grant? To whom?
- What is reachable from here (chain next)?
- Is it pre-auth or post-auth? single-tenant or cross-tenant?
- Quantify: records exposed, privilege gained, systems reachable.

## 5. Severity

Compute a CVSS v3.1/v4.0 vector and justify each metric. Map:

- CWE (specific, not generic)
- OWASP Top 10 / API Top 10 category
- MITRE ATT&CK technique(s)

Sanity-check against real impact — do not inflate. A confirmed pre-auth RCE is
critical; a reflected string with no execution is not.

## 6. Finding file template

```markdown
# <title>

- ID / asset / date / tester
- Severity + CVSS vector
- CWE / OWASP / ATT&CK
- Confidence: high/medium/low

## Summary
## Root cause
## Attack path
## Reproduction (minimal, exact)
## Evidence (paths)
## Impact / business impact
## Remediation
## Retest / verification
## False-positive analysis
```

Only write to `findings/` when confidence is high. Otherwise keep it in
`notes/` as an open candidate and keep testing.
