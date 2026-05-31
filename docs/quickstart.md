# signrun quickstart

Sixty seconds from cold install to a verifiable signed manifest. Targets Python 3.10-3.13 on macOS and Linux.

## 1. Install (10 seconds)

```bash
pip install signrun
```

Install signrun into the **same Python environment** as the pipeline you want to wrap. signrun spawns the wrapped script via `sys.executable`, so the wrapped script's interpreter must have `signrun._trace` importable. In practice: activate your project's virtualenv first, then `pip install signrun` into it.

## 2. Initialize (5 seconds)

```bash
signrun init
```

This generates a fresh Ed25519 keypair at `~/.signrun/keys/default.ed25519` (private, mode 0600) and `default.ed25519.pub` (public, mode 0644). It also writes your fingerprint to `~/.signrun/PUBKEY_FINGERPRINT.txt`. Actual terminal output (abbreviated; the published version contains backup + publication guidance plus the schema URL):

```
Generated Ed25519 keypair under ~/.signrun/keys:
  private: ~/.signrun/keys/default.ed25519  (mode 0600)
  public:  ~/.signrun/keys/default.ed25519.pub   (mode 0644)

Your fingerprint:  sha256:1452c0f50a032821ccecbb0d4f0dc55c10db0a94266ce1f5882da128c2420c42
Saved to:          ~/.signrun/PUBKEY_FINGERPRINT.txt
```

For the quickstart, paste the fingerprint into a scratch file or environment variable. For a real launch, publish it durably (see [`trust-anchor.md`](trust-anchor.md)).

## 3. Declare your run (15 seconds)

Create `signrun.yaml` next to the script you want to wrap:

```yaml
inputs:
  - data/input.csv
  - configs/run.yaml
outputs:
  - results/summary.json
  - figures/figure_1.png
```

Globs (`data/*.csv`) and directories (`data/`) are both supported. Literal paths must exist before wrap; globs that match zero files raise an error unless you pass `--allow-empty-globs`. Symlinks are rejected (see [`coverage-limits.md`](coverage-limits.md) -- HPC users with shared-data symlinks need to copy or wait for v0.2).

## 4. Wrap (varies -- your script's runtime)

```bash
signrun wrap pipeline.py
```

If your script takes args, separate them with `--`:

```bash
signrun wrap pipeline.py -- --seed 42 --output-dir results/
```

signrun captures inputs, runs your script via `sys.executable`, captures outputs, re-hashes inputs for TOCTOU detection, and writes `manifest.json` next to where you ran wrap. Actual terminal output for a successful run:

```
signrun wrap: wrote manifest to /path/to/manifest.json
```

Failed runs (non-zero exit from your script) preserve the manifest with `predicate.exit_code != 0` and print a warning. The CLI exits with code 17 so automation does not silently proceed.

## 5. Verify (1 second)

The most useful verification is yours-against-yours:

```bash
signrun verify --fingerprint sha256:<your-fingerprint> manifest.json
```

Actual terminal output for a clean trusted-verified run (exit 0):

```
signrun verify: trusted signer verified
  recomputed fingerprint: sha256:1452c0f50a032821ccecbb0d4f0dc55c10db0a94266ce1f5882da128c2420c42
  supplied fingerprint:   sha256:1452c0f50a032821ccecbb0d4f0dc55c10db0a94266ce1f5882da128c2420c42
```

For a third party who downloaded your manifest, same command with your published fingerprint. If the fingerprint they fetched matches the manifest's embedded pubkey AND all declared artifacts on their filesystem match, they get exit 0.

If they verify WITHOUT a fingerprint, actual output (exit 1):

```
signrun verify: signature valid, signer untrusted
  recomputed fingerprint: sha256:1452c0f50a032821ccecbb0d4f0dc55c10db0a94266ce1f5882da128c2420c42
  -> ARTIFACT CHECKS SKIPPED: signer is untrusted; declared paths NOT hashed.
     Pass --check-untrusted-artifacts to opt in (allows local reads of paths
     the manifest names; see docs/threat-model.md).
```

This is intentional: untrusted manifests do not trigger local file reads by default (see [`threat-model.md`](threat-model.md) for the security reasoning).

## 6. Demonstrate drift detection (optional, 20 seconds)

To prove signrun catches changes, modify a declared input:

```bash
echo "tampered" > data/input.csv
signrun verify --fingerprint sha256:<your-fingerprint> manifest.json
```

Actual output (exit 2):

```
signrun verify: trusted signer verified
  recomputed fingerprint: sha256:1452c0f50a032821ccecbb0d4f0dc55c10db0a94266ce1f5882da128c2420c42
  supplied fingerprint:   sha256:1452c0f50a032821ccecbb0d4f0dc55c10db0a94266ce1f5882da128c2420c42
  artifact drift (1 entry/entries):
    [input] data/input.csv (modified): manifest='5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03' actual='92e78d0b032962f47792a9fa95fd981ef63e1e3ef074d536d6304c75eddbe29f'
```

Restore the file, verify again, and you're back to exit 0.

## Inspect (optional)

`signrun inspect manifest.json` pretty-prints the envelope, decodes the in-toto Statement, and surfaces a summary. No filesystem access; useful for "what does this manifest actually claim?"

## What's next

- Publish your fingerprint on a durable channel ([`trust-anchor.md`](trust-anchor.md)).
- Read what signrun does NOT capture ([`coverage-limits.md`](coverage-limits.md)).
- Read the security model ([`threat-model.md`](threat-model.md)).
- See the manifest schema if you're building tooling on top of signrun ([`schema.md`](schema.md)).

## Common errors

| Exit | Likely cause | Fix |
|---|---|---|
| 10 (MissingKey) | Ran `signrun wrap` before `signrun init` | Run `signrun init` first |
| 14 (NoInputsDeclared) | `signrun.yaml` empty or input declaration doesn't resolve | Check file paths in `inputs:` |
| 15 (NoOutputsDeclared) | Script exited 0 but a declared output is missing | Fix declaration or check why the script didn't write it |
| 16 (InterpreterUnavailable) | signrun installed in a different venv than the wrapped script's interpreter | `pip install signrun` in the project venv |
| 17 (WrapExecutionError) | Wrapped script exited non-zero | Inspect manifest; the failure is preserved |
| 5 (InputInstabilityDetected) | A declared input changed during execution | Investigate the script; re-run with `--allow-unstable-inputs` if intentional |
