# Security Policy

signrun produces and verifies cryptographic integrity records. A defect in how
it signs, verifies, or scopes those records is a security issue, not just a bug.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository
(**Security → Report a vulnerability**). If that is unavailable, email
`zzirblake@gmail.com` with `signrun security` in the subject.

Please do not open a public issue for a suspected vulnerability until it has been
triaged and a fix or mitigation is available.

Include, where possible: the signrun version, a minimal manifest or command that
reproduces the issue, and what you expected versus what happened.

## What is in scope

- Signature verification bypass (a tampered manifest that verifies as clean).
- Trust-anchor confusion (a manifest signed by one key accepted as another).
- `keyid` or envelope-field manipulation that changes a trust decision.
- Path traversal or unintended file reads during `signrun verify`.
- Private-key handling defects in `signrun init`.

## What is NOT a vulnerability

The capture-coverage limits documented in
[`docs/coverage-limits.md`](docs/coverage-limits.md) and
[`docs/threat-model.md`](docs/threat-model.md) are deliberate v0.1 scope, not
defects. In particular, v0.1 does not capture subprocess children, C-extension
I/O, external network/database I/O, or execution time, and it does not bind a
key to a real-world identity. A report that signrun "fails" to attest one of
these is a feature request for a future version, not a vulnerability.

Read [`docs/threat-model.md`](docs/threat-model.md) before reporting; it states
precisely what a signrun manifest does and does not prove.
