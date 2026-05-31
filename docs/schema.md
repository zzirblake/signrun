# signrun manifest schema (v0.1)

The signrun manifest is a DSSE envelope wrapping an in-toto Statement v1 whose `predicate` is signrun's Provenance predicate. This document specifies the on-disk format. The `predicateType` URL is `https://corman.io/signrun/Provenance/v0.1`.

## Stability commitment

- **v0.1.x patches** add fields and fix bugs but do NOT break existing v0.1 verifiers. Field semantics in this document are immutable for v0.1.x.
- **v0.2** may add new required fields. The `predicateType` URL bumps to `/v0.2`; v0.1 verifiers reject the new version explicitly.
- The schema lives at the predicateType URL; future verifiers can dereference it for canonical validation.

## Envelope (DSSE)

Reference: <https://github.com/secure-systems-lab/dsse/blob/master/envelope.md>.

```jsonc
{
  "payloadType": "application/vnd.in-toto+json",
  "payload": "<base64(canonical-JSON Statement bytes)>",
  "signatures": [
    {
      "keyid": "sha256:<pubkey-fingerprint>",
      "sig": "<base64(Ed25519 signature over PAE)>"
    }
  ]
}
```

The signature is over the DSSE Pre-Authentication Encoding (PAE) per <https://github.com/secure-systems-lab/dsse/blob/master/protocol.md>:

```
PAE = b"DSSEv1 " + ascii(len(payloadType_bytes)) + b" " + payloadType_bytes
                + b" " + ascii(len(payload_bytes)) + b" " + payload_bytes
```

where `payload_bytes` is the canonical-JSON bytes of the Statement (NOT the base64 string in the envelope's `payload` field). `ascii(n)` is the decimal ASCII representation of `n` as a byte string.

**`signatures[i].keyid` is informational and NEVER trusted for verification decisions.** signrun verifiers recompute the fingerprint from the embedded public key bytes inside the signed payload (see "Statement" below) and ignore `keyid`. An attacker can stuff any string into `keyid` without invalidating the signature.

## Statement (in-toto v1)

Reference: <https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md>.

```jsonc
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {"name": "outputs/result.json", "digest": {"sha256": "<hex>"}}
  ],
  "predicateType": "https://corman.io/signrun/Provenance/v0.1",
  "predicate": { /* see below */ }
}
```

### `subject` semantics

The artifacts the attestation is ABOUT. For signrun:

- **Default mode.** `subject[]` contains entries for every declared output. Names are paths relative to `cwd`; digests are SHA256 hex.
- **`--allow-discovered-outputs` mode.** `subject[]` contains entries for every file the cwd-diff detected as new or modified post-run. `capture_coverage.outputs == "best_effort_cwd_diff"`.
- **Failed-run mode (`predicate.exit_code != 0` AND no real outputs).** `subject[]` is exactly one synthetic entry: `{"name": "<execution_failed>", "digest": {"sha256": "e3b0c4...855"}}` (sha256 of empty bytes). Verify recognizes this and skips output-drift checks.

A manifest may NOT mix the synthetic `<execution_failed>` marker with real subjects -- `verify` rejects it as schema-inconsistent.

## Predicate (signrun Provenance v0.1)

```jsonc
{
  "run_id": "<uuid>",
  "captured_at": "<ISO 8601 UTC>",
  "wrapper_version": "0.1.0",
  "command": ["python", "script.py", "--seed", "42"],
  "working_dir": {
    "path": "/abs/path/to/cwd",
    "root_sha256": "<merkle root of included files at wrap start>"
  },
  "git": {
    "sha": "<rev-parse HEAD or null>",
    "dirty": true,
    "remote": "git@github.com:org/repo.git"
  },
  "runtime": {
    "python_version": "3.11.7",
    "platform": "darwin",
    "interpreter_path": "/abs/path/to/python",
    "installed_packages_sha256": "<hash of pip freeze>",
    "dependency_spec_sha256": {"name": "pyproject.toml", "sha256": "<hex>"},
    "lockfile": {"path": "uv.lock", "sha256": "<hex>"}
  },
  "code": {
    "entrypoint": {"path": "script.py", "sha256": "<hex>"},
    "imported_modules": [
      {"name": "myproject.utils", "path": "myproject/utils.py", "sha256": "<hex>"}
    ]
  },
  "declared_inputs": [
    {"path": "data/in.csv", "sha256": "<hex>", "size": 12345}
  ],
  "declared_outputs": [
    {"path": "outputs/result.json", "sha256": "<hex>", "size": 678}
  ],
  "discovered_outputs": [],
  "unstable_artifacts": [],
  "env_keys": ["SEED", "PYTHONHASHSEED"],
  "env_values_sidecar": null,
  "exit_code": 0,
  "duration_ms": 12345,
  "parent_refs": [],
  "verification_material": {
    "public_key": {
      "algorithm": "ed25519",
      "key_bytes_base64": "<32-byte raw Ed25519 pubkey, base64>"
    }
  },
  "capture_coverage": {
    "inputs": "declared",
    "outputs": "declared",
    "imports": "sys_audit_python_only",
    "input_stability": "stable",
    "subprocess_children": "not_captured",
    "external_io": "not_captured",
    "c_extension_io": "not_captured",
    "observed_external_reads": false
  }
}
```

### Required fields

All fields above are required EXCEPT:

- `git.sha` / `git.dirty` / `git.remote` MAY be null if cwd is not a git repo.
- `runtime.dependency_spec_sha256` MAY be null if no spec file exists in cwd.
- `runtime.lockfile` MAY be null if no lockfile exists in cwd.
- `discovered_outputs` is `[]` unless `--allow-discovered-outputs` was set at wrap.
- `unstable_artifacts` is `[]` unless `capture_coverage.input_stability == "unstable_run"`.
- `env_values_sidecar` is null unless `--include-env-values` was set.
- `parent_refs` is `[]` in v0.1 (reserved for v0.2 Merkle DAG composition).

### `verification_material.public_key.key_bytes_base64`

The 32-byte raw Ed25519 public key, base64-encoded. This is the field signrun verifiers use to recompute the fingerprint. NEVER read the envelope's `keyid` for trust decisions.

### `capture_coverage` semantics

All `capture_coverage` fields are part of the signed predicate. They are
**producer-declared context**: the wrapper records what it did and did not
capture. They are NOT all enforced by the verifier. The verifier acts on
exactly one of them, `input_stability`; the rest are signed statements the
human reading the manifest uses to decide what else to ask about. See
"Producer schema vs verifier-enforced invariants" below.

| Field | Possible values | Verifier behavior |
|---|---|---|
| `inputs` | `"declared"`, `"none_declared"` | Informational. `none_declared` only with `--allow-no-inputs`. |
| `outputs` | `"declared"`, `"best_effort_cwd_diff"` | Informational. `best_effort_cwd_diff` only with `--allow-discovered-outputs`. |
| `imports` | `"sys_audit_python_only"` | Informational. The only mode in v0.1. |
| `input_stability` | `"stable"`, `"unstable_run"` | **Enforced.** `unstable_run` (only set with `--allow-unstable-inputs`) is rejected for attribution by default (exit 5). |
| `subprocess_children` | `"not_captured"` | Informational. Constant in v0.1. |
| `external_io` | `"not_captured"` | Informational. Constant in v0.1. |
| `c_extension_io` | `"not_captured"` | Informational. Constant in v0.1. |
| `observed_external_reads` | `true`, `false` | Informational. `true` when the audit hook saw a file opened outside `cwd` and outside the declared inputs during the run. A signal to the reader that the run touched paths signrun did not hash. |

See [`coverage-limits.md`](coverage-limits.md) for what each `not_captured` scope means in practice.

### Producer schema vs verifier-enforced invariants

This document specifies the **producer schema**: the fields `signrun wrap`
emits. A conforming producer MUST emit all required fields. A v0.1 verifier
does NOT re-derive or enforce every field; it enforces a specific set of
invariants and treats the rest as signed context:

- **Enforced by `signrun verify`:** the DSSE signature over the PAE; the
  `predicateType` value (unknown types are rejected, exit 13); the recomputed
  fingerprint vs an externally-supplied anchor; synthetic-marker subject
  consistency; `input_stability` (`unstable_run` rejected by default);
  artifact drift for the entries in `declared_inputs`, `declared_outputs` /
  `discovered_outputs`, `code.entrypoint`, and `code.imported_modules`.
- **Producer-declared context (signed, not verifier-enforced):** the remaining
  `capture_coverage` fields, `runtime.*`, `git.*`, `command`, `captured_at`,
  `duration_ms`, `working_dir`, `env_keys`. A verifier surfaces these to the
  reader but does not act on them. They are trustworthy only to the degree the
  signer is trusted.

## Canonical JSON serialization

The Statement bytes that enter the PAE are produced by:

```python
json.dumps(statement, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

Properties:

- Object members sorted lexicographically by key.
- No whitespace after `:` or `,`.
- No insignificant whitespace anywhere.
- Non-ASCII characters emitted as UTF-8 bytes (not `\u00xx` escapes).
- UTF-8 byte sequence.

This is NOT strictly RFC 8785 JCS. The v0.1 predicate intentionally avoids floats in semantically-significant positions (all numeric fields are integers: `exit_code`, `duration_ms`, `size`), so the gap between this serialization and JCS does not surface. v0.2 may adopt a stricter spec via a dedicated dependency; in that case the predicateType URL bumps and existing v0.1 manifests remain valid against the v0.1 verifier.

## Versioning

`predicateType` is the version axis. v0.1's URL is `https://corman.io/signrun/Provenance/v0.1`.

**v0.1 verifiers reject any other `predicateType` explicitly** with `StatementSchemaError` (exit 13). This includes future v0.2/v0.3 manifests and any third-party predicate format. v0.1 chose the narrow contract -- "we verify what we understand or we refuse to verify" -- rather than implementing a generic in-toto fallback path that would only be partially useful (signature-and-subject verification without predicate-aware drift detection).

A future version may add backward-compatible fallback semantics:

1. Validate the in-toto Statement structure.
2. Verify the DSSE signature against the embedded pubkey.
3. Skip predicate-specific drift detection.

But v0.1 does not implement this; downstream tools that want cross-version compatibility should pin to a specific signrun version per manifest.

## File layout on disk

`signrun wrap` writes:

- `manifest.json` (or `--out <path>`): the DSSE envelope, pretty-printed JSON with sorted keys for diff stability.
- `~/.signrun/runs/<run_id>/audit.jsonl`: the tracer audit log (imports + best-effort opens). Local-only; not part of the manifest; not signed. Wrapped stdout/stderr pass through to the terminal; v0.1 does NOT tee them to log files.
- `manifest.env.json` (if `--include-env-values`): the env-values sidecar. NOT signed. Referenced by `predicate.env_values_sidecar`.

The on-disk manifest format is pretty-printed for diff/review readability. The bytes that enter the PAE are the canonical-JSON Statement bytes inside the base64 `payload` field, NOT the pretty-printed envelope.
