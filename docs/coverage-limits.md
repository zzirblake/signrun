# Coverage limits

What `signrun` v0.1 captures and what it does NOT. Limitations are documented here and surfaced in `predicate.capture_coverage` *where v0.1 encodes them in the manifest*. A few limitations (notably the `--allow-discovered-outputs` silent-skip path) are documented in this file but NOT yet recorded in signed metadata; verifiers must consult the docs in addition to the manifest's `capture_coverage` block. v0.2 may surface more limitations in signed fields.

## What v0.1 captures

For a successful `signrun wrap` run, the manifest's `subject` and `predicate` contain:

- **Declared inputs.** Files matching the `inputs:` patterns in `signrun.yaml` or `--input <path>` flags. Globs, literal paths, and directory recursive walks. Each file hashed with streaming SHA256.
- **Declared outputs.** Same, for `outputs:` / `--output <path>`. Used to populate the in-toto Statement `subject[]`.
- **Entrypoint script.** Path under `cwd`, SHA256 hash, size.
- **Project-local imported modules.** Every Python module imported during execution whose source file resolves under `cwd`. Captured via `sys.audit` import-hook in the tracer subprocess. Paths stored relative to `cwd` for cross-machine portability.
- **Runtime fingerprint.** Python version, platform, interpreter path (from the target interpreter when `--interpreter` overrides), `installed_packages_sha256` (resolved snapshot of `pip freeze`), `dependency_spec_sha256` (intent from `pyproject.toml` / `setup.py` / `requirements.txt`), `lockfile` (`{path, sha256}` from `uv.lock` / `poetry.lock` / etc. if present).
- **Git state.** SHA, dirty bit, remote URL (best-effort; null if cwd is not a git repo).
- **Environment-variable keys.** Names only by default. Values opt-in via `--include-env-values`, written to a separate unsigned `manifest.env.json` sidecar that is NOT part of the attestation.
- **Working-directory Merkle root.** SHA256 of the included file set at wrap-start time, for fast change detection.
- **Execution metadata.** Command, exit code, duration.
- **TOCTOU stability state.** `capture_coverage.input_stability` = `stable` if pre-run and post-run hashes match, `unstable_run` if they differ.

## What v0.1 does NOT capture

These limitations are by design for v0.1. Each is documented and flagged in `capture_coverage` where applicable.

### Subprocess and exec'd children

`subprocess.Popen`, `os.exec*`, `os.spawn*`, `multiprocessing.Pool` with `spawn` or `forkserver`, and any other mechanism that spawns a child Python process do NOT inherit signrun's audit hook. Imports and file I/O inside the child are invisible to the manifest.

The manifest's `capture_coverage.subprocess_children` field is always `"not_captured"` in v0.1. A pipeline that forks workers will produce a manifest that records the parent's imports and the parent's file I/O only.

What this means: if your pipeline architecture distributes work across worker processes, declare the inputs each worker reads explicitly via `signrun.yaml` so they're part of the attested input set rather than hidden from the audit log.

### C-extension and direct-syscall I/O

The audit hook fires for `builtins.open`, `os.open`, `io.open`, and Python's `_io` layer entry points. C extensions that call `fopen()` / `CreateFile()` / `mmap()` / direct OS syscalls bypass the hook. Concretely affected:

- NumPy `memmap` (the file is opened via C, not Python).
- HDF5 / h5py reads (libhdf5 opens files directly).
- libcurl-based downloads.
- TensorFlow / PyTorch dataset loaders that use C++ I/O.

`capture_coverage.c_extension_io` is always `"not_captured"`. Declare these files explicitly via `inputs:` / `outputs:` so they're hashed by signrun's own file-walk path rather than relying on the audit hook.

### External I/O

Networks, sockets, databases, message queues, cloud object stores (S3, GCS, Azure Blob), HTTP requests, gRPC, etc. are by their nature external to the workspace and cannot be hashed file-by-file. `capture_coverage.external_io` is always `"not_captured"`.

If your pipeline reads from S3, the manifest will not record what was read or when. Possible mitigations (out of scope for v0.1):

- Use a local cache layer (e.g., `s3fs` with a local cache directory) and declare the cache directory as an input.
- Wrap the external fetch in a pre-step that downloads to a workspace file, then declare that workspace file as input to the actual analysis run.

### Symlinks and external-shared-storage layouts

`signrun wrap` refuses to capture symlinks. This is a v0.1 simplification, not a security stance:

- HPC layouts where `data/raw.h5` is a symlink to `/scratch/shared/raw.h5` are NOT supported.
- Editable installs (`pip install -e .`) typically work. `code.imported_modules` keeps modules whose source resolves under `cwd`, then drops anything matching the exclude globs (`.venv/`, `__pycache__/`, `node_modules/`, and the rest of the default set). This is **exclude-path based, not dependency-aware**: a third-party package vendored into a directory under `cwd` that is NOT in the exclude globs (for example `vendor/`) is treated as project-local code and hashed into `imported_modules`. Add such directories to the exclude globs if you do not want them recorded.
- Declared paths that resolve through symlinks raise `NoInputsDeclared` / `NoOutputsDeclared` naming the symlink and the link target.

Workarounds:

- Copy the external data into the workspace (`cp /scratch/shared/raw.h5 data/raw.h5`) and declare the copy.
- Use a bind mount that presents the external path as if it were workspace-local.
- Wait for v0.2's planned external-artifact-root feature, which will support explicit trusted external paths in declarations.

### Discovered-outputs silent skip

`--allow-discovered-outputs` opts into best-effort post-execution detection of new + modified files in the working directory. In this mode, individual unsafe entries (symlinks, special files) encountered during the cwd walk are **silently skipped** rather than raising: the user explicitly chose best-effort coverage.

What this means: a `--allow-discovered-outputs` manifest may omit symlinked outputs without naming them. The `discovered_outputs` list contains only safely-captured files. This is a documented v0.1 limitation; v0.2 may add `capture_coverage.skipped_discovered_outputs` to surface the skipped paths in signed metadata. For now: if you care about completeness, prefer explicit declared outputs.

### Author identity

The signature proves only that whoever controlled the embedded private key signed the manifest. Identity binding requires the verifier to obtain the signer's fingerprint out-of-band from a channel they trust (see [`trust-anchor.md`](trust-anchor.md)).

`capture_coverage` does NOT carry an identity field; v0.1 explicitly refuses to claim identity it cannot prove. v0.3 plans Sigstore-keyless attestation to embed verifiable OIDC-anchored identity.

### Execution time

`predicate.captured_at` is the local clock value at wrap time. It is unsigned by any third-party timestamp authority. An attacker with the signing key can post-date or backdate a manifest by setting their clock.

v0.3 may integrate RFC 3161 timestamping.

### TOCTOU mutate-read-restore

The post-execution stability check (`step 7.5` in `wrap.py`) catches inputs that changed and STAYED changed. A wrapped script that modifies an input, reads the modified content, then restores the original bytes BEFORE post-execution re-hashing produces a manifest whose declared input hashes match the original bytes but whose actual execution used different content.

This is an inherent limitation of wrapper-based attestation. Defense requires sandboxing or filesystem-level audit (kAudit, eBPF), which are out of scope for v0.1. Mitigation: don't run untrusted scripts. signrun is for users attesting their own honest computations, not for sandboxing adversarial code.

## How verifiers should read `capture_coverage`

Every field in `capture_coverage` is informational and signed. A verifier reading the manifest should treat these values as ground truth about what the run did and did not capture, and adjust their trust expectations accordingly:

```json
"capture_coverage": {
  "inputs": "declared",
  "outputs": "declared",
  "imports": "sys_audit_python_only",
  "input_stability": "stable",
  "subprocess_children": "not_captured",
  "external_io": "not_captured",
  "c_extension_io": "not_captured"
}
```

A manifest with `"input_stability": "unstable_run"` is refused by verify by default (exit 5). A manifest with `"subprocess_children": "captured"` does not exist in v0.1: if you see this field with any value other than `"not_captured"`, the manifest is malformed or from a future version.

## What v0.2+ may add

- External artifact roots (HPC-friendly symlink support with explicit trust declarations).
- Subprocess and multiprocessing capture (likely via LD_PRELOAD-style file-access tracer).
- Skipped-discovered-output count surfaced in signed `capture_coverage`.
- Stronger TOCTOU defense via kernel audit-subsystem integration.

These are deferred. v0.1 commits to the scope above, documented honestly.
