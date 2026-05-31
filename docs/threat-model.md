# signrun threat model

What `signrun` v0.1.0 does, what it does NOT do, and what an attacker can and cannot accomplish against it. Lead in 30 seconds:

> **v0.1 attests only regular files physically within the verification workspace. It refuses symlinked or external shared-data layouts. Trusted verification may hash arbitrarily large declared files. Verifying an untrusted manifest does NOT trigger artifact reads by default.**

Everything else here is detail.

## What a signrun manifest proves (and what it doesn't)

A `signrun verify` exit-0 outcome with `--fingerprint <signer's-published-key>` proves:

1. **Envelope self-consistency.** The DSSE signature in `signatures[i].sig` was produced over the Pre-Authentication Encoding (PAE) of `(payloadType, payload_bytes)` by the Ed25519 key whose 32 bytes appear in `predicate.verification_material.public_key.key_bytes_base64`.
2. **Trust-anchor match.** The fingerprint recomputed from those embedded pubkey bytes matches the fingerprint the verifier supplied via `--fingerprint` or `--pubkey` (typically obtained from the signer's published channel: GitHub README, tagged release commit, personal website).
3. **Artifact identity.** Every file named in `predicate.declared_inputs`, `predicate.declared_outputs` (or `discovered_outputs` if opted in), `predicate.code.entrypoint`, and `predicate.code.imported_modules` (project-local only) is bit-for-bit identical on the verifier's filesystem to what the signer hashed at wrap time.

It does **not** prove:

- That the signer is anyone in particular. The signature only proves whoever controlled the embedded key signed the bytes. Identity binding requires the verifier to obtain the pubkey or fingerprint out-of-band from a channel they trust. The chain is "continuity with a published key," not real-world identity. Channel compromise (GitHub account hijack, web page replacement) defeats attribution; see [`trust-anchor.md`](trust-anchor.md).
- When the signing happened. `predicate.captured_at` is self-reported and unsigned by any third-party timestamp authority. RFC 3161 timestamping is v0.3.
- That the captured artifacts represent the complete set the script touched. See [`coverage-limits.md`](coverage-limits.md) for the explicit list of what v0.1 does NOT capture.
- That the wrapped script's results are correct, meaningful, or non-malicious. signrun records identity, not semantics.
- Regulatory compliance with NIH DMS, NSF Public Access, or EU AI Act Article 10. The manifest is a useful primitive but does not by itself satisfy any specific policy.

## Trust anchor model

v0.1 explicitly does not embed identity. The flow is:

1. **Signer publishes their fingerprint** on a channel the verifier can find: GitHub profile README, tagged release commit, corman.io homepage, README of the project being attested. Immutable channels (tagged release commits) are stronger trust anchors than mutable ones (README text).
2. **Signer wraps and ships the manifest** alongside the artifact / figure / dataset.
3. **Verifier obtains the fingerprint** from the channel they trust, runs `signrun verify --fingerprint <hex>`, and gets exit 0 if the fingerprint matches the manifest's embedded pubkey AND all declared artifacts match.

What this protects against:

- **Manifest tampering after signing.** Any modification to the envelope payload, the Statement, the signature, the embedded pubkey, or any declared artifact's content surfaces as `SignatureInvalid` (exit 3), `DriftDetected` (exit 2), or `AnchorMismatch` (exit 4).
- **Forged `keyid`.** The DSSE envelope's `signatures[i].keyid` field is informational and NOT part of the signed PAE. An attacker can stuff a victim's fingerprint into `keyid` while signing with their own key. signrun verify ALWAYS recomputes the fingerprint from the signed `verification_material.public_key.key_bytes_base64`, never from `keyid`.
- **Attacker-rekey forgery.** An attacker who modifies a signed artifact, generates a new keypair, embeds it, and re-signs the manifest produces a self-consistent envelope. Without `--fingerprint`, verify reports `signer untrusted` (exit 1). With `--fingerprint <correct>`, the recomputed fingerprint does NOT match and verify reports `AnchorMismatch` (exit 4).

What this does NOT protect against:

- **Trust-anchor channel compromise.** If an attacker controls the signer's GitHub profile or website and replaces the published fingerprint with their own, verifiers fetching the fingerprint will trust the attacker's manifests. Mitigation: pin to immutable channels (tagged commits) and retain historical fingerprints alongside the current one after key rotation. v0.3 plans Sigstore-keyless attestation to close this gap with OIDC + Fulcio + Rekor.
- **Compromised signer.** If the attacker exfiltrates the signer's private key, they can produce manifests that verify cleanly against the published fingerprint. signrun has no revocation mechanism in v0.1.

## TOCTOU window

`signrun wrap` hashes declared inputs and the entrypoint BEFORE executing the script, then re-hashes AFTER. If any declared input or the entrypoint changes between pre-hash and post-hash, signrun raises `InputInstabilityDetected` (exit 5) and refuses to emit a publishable manifest. `--allow-unstable-inputs` downgrades to a manifest with `capture_coverage.input_stability == "unstable_run"`, and verify refuses such manifests for attribution claims by default (exit 5).

What this catches:
- Shared-workspace TOCTOU: another user / another process modifies a declared input during a long-running script.
- Self-modifying scripts that overwrite their own declared inputs.

What this does NOT catch:
- **Mutate-read-restore.** A malicious wrapped script that modifies an input, reads the modified content, then restores the original bytes before the post-execution stability check produces a manifest that captures the original-byte hash but ran on different content. This is an inherent limitation of wrapper-based attestation; the only defense is sandboxing (out of scope for v0.1).
- Modifications between wrap completion and verify. The manifest claims "these bytes existed at this hash at wrap time"; verify reports drift if the bytes changed since. No timestamp authority means "since when" is self-reported.

## Workspace boundary

**v0.1 attests only regular files physically within the verification workspace.** Specifically:

- All declared inputs, declared outputs, the entrypoint script, and project-local imported modules must resolve under the working directory (`cwd`).
- Symlinks are rejected at capture time. The error names the offending path.
- FIFOs, devices, sockets, and other special files are rejected.
- No file size cap is enforced for trusted verification. signrun hashes regular files of any size via streaming 1 MB chunks; very large datasets take proportional time.

What this means in practice:
- **HPC shared-data layouts that symlink datasets into the project tree are NOT supported in v0.1.** Users must either copy the data into the workspace, or wait for v0.2's planned external-artifact-root feature.
- **Editable installs (`pip install -e .`) typically work** because project-local imports are tracked via `code.imported_modules` with relative paths; stdlib and site-packages identity is captured via `runtime.installed_packages_sha256`.
- A `signrun wrap` that succeeds is guaranteed to produce a manifest `signrun verify` can process on the same filesystem. Capture and verify enforce the same workspace + file-type constraints.

## Untrusted-manifest reads

`signrun verify` on a manifest WITHOUT `--fingerprint` or `--pubkey` (signer untrusted) **skips artifact-hash recomputation by default**. The verifier confirms envelope self-consistency, reports the trust state, and exits 1. It does NOT hash any local file the manifest names.

Why: an untrusted manifest could name attacker-selected paths under the workspace (`.env`, `~/.bash_history` if cwd happens to be `~`, unpublished local results). Even with the workspace + file-type + symlink restrictions, hashing those files and printing the hashes would leak information.

To opt in: `signrun verify --check-untrusted-artifacts <manifest>`. Use this when verifying your own untrusted manifest (e.g., before publishing your fingerprint, or while developing). The threat statement is: "I accept that this manifest may name local files I did not intend to expose, and I want signrun to hash them anyway."

**Trusted verification (`--fingerprint <matching-hex>`)** does NOT skip artifact reads. By committing to a specific fingerprint, the verifier asserts they trust the publication channel that fingerprint came from; signrun assumes they want full coverage.

## Trusted unbounded I/O

A trusted-verified `signrun verify` may perform **unbounded disk I/O on declared large artifacts.** This is intentional: scientific datasets routinely exceed gigabyte and terabyte scales, and an artificial size cap would create a class of "unverifiable by construction" manifests. The S_ISREG check still prevents reads of FIFOs, devices, and other pseudo-files (the actual DoS surface). Real files of any size are hashed via streaming.

Operational implication: verifying a manifest that names a 500 GB HDF5 file will take however long the local disk takes to read 500 GB. If you don't trust the signer's discretion about what to declare, do not pass `--fingerprint`.

## Key loss

v0.1 supports no key recovery. If you lose your private key:
- Previously-emitted manifests remain verifiable. Each manifest carries the full public key in `predicate.verification_material.public_key.key_bytes_base64`; the fingerprint you published is still valid.
- You cannot sign new manifests with the same identity. You must generate a new keypair via `signrun init --force` and publish the new fingerprint. Retain the old fingerprint alongside the new one on your publication channel so verifiers of old manifests can still find it.

## Exit code reference

| Exit | Meaning |
|---|---|
| 0 | Trusted-verified, all artifacts match, wrapped run succeeded (or `--allow-untrusted` / `--allow-failed-run` opt-in) |
| 1 | Signer untrusted (no anchor supplied) |
| 2 | Artifact drift detected (declared input / output / code / imported module differs) |
| 3 | Signature invalid (DSSE PAE check fails) |
| 4 | Anchor mismatch (`--fingerprint` or `--pubkey` supplied but does not match recomputed fingerprint) |
| 5 | Input instability (TOCTOU detected at wrap time; manifest carries `unstable_run` flag) |
| 6 | Runtime drift under `--strict-runtime` (installed_packages / lockfile / platform differs) |
| 7 | Trusted-verified failed run (wrapped script exited non-zero; manifest itself is authentic) |
| 10-17 | Operational errors (MissingKey, KeyloadError, EnvelopeSchemaError, StatementSchemaError, NoInputsDeclared, NoOutputsDeclared, InterpreterUnavailable, WrapExecutionError) |

Exit-code precedence within a single verify run: SignatureInvalid (3) > DriftDetected (2) > strict-runtime drift (6) > input instability (5) > anchor mismatch (4) > untrusted no-anchor (1) > trusted failed-run (7) > trusted success (0). The "stronger evidence of tampering" reading always wins.

## What v0.2+ may change

- **External artifact roots.** Support for declaring trusted external paths (HPC shared storage, external datasets) without copying them into the workspace.
- **Sigstore-keyless attestation.** Identity binding via OIDC + Fulcio + Rekor; eliminates the trust-anchor channel-compromise gap.
- **RFC 3161 timestamping.** Third-party-attested signing time.
- **Merkle DAG composition.** `parent_refs` populated so chains of dependent manifests can be verified as a graph (e.g., "this figure's manifest references the dataset's manifest references the source-acquisition manifest").

These are deferred work and explicitly out of scope for v0.1.
