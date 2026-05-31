"""argparse CLI dispatcher for signrun.

Subcommands:

- ``signrun init`` -- generate an Ed25519 keypair under ``~/.signrun/keys/``,
  print the fingerprint with publication + backup guidance.
- ``signrun wrap <script.py> -- [args...]`` -- wrap a Python entrypoint and
  emit a signed manifest.
- ``signrun verify <manifest.json> [--pubkey | --fingerprint]`` -- verify a
  manifest's signature, trust anchor, and artifact hashes.
- ``signrun inspect <manifest.json>`` -- pretty-print a manifest without
  verifying.

Exit codes are defined in ``signrun.exceptions``.
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from pathlib import Path

from signrun import __predicate_type__, __version__
from signrun.config import load_config, save_config
from signrun.exceptions import SignrunError, WrapExecutionError
from signrun.inspect import inspect_manifest
from signrun.sign import (
    compute_fingerprint,
    generate_keypair,
    load_private_key,
    load_public_key,
    parse_fingerprint,
    save_keypair,
)
from signrun.verify import TrustState, verify_manifest
from signrun.wrap import (
    WrapDeclarations,
    WrapOptions,
    load_declarations_from_yaml,
    wrap,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="signrun",
        description="Signed integrity records for scientific Python pipelines.",
    )
    parser.add_argument("--version", action="version", version=f"signrun {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=False)

    # init
    init_parser = subparsers.add_parser(
        "init",
        help="Generate an Ed25519 keypair under ~/.signrun/keys/.",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing keypair (default: refuse).",
    )

    # wrap
    wrap_parser = subparsers.add_parser(
        "wrap",
        help="Wrap a Python entrypoint and emit a signed manifest.",
    )
    wrap_parser.add_argument("script", help="Path to the Python script to wrap.")
    wrap_parser.add_argument(
        "--out",
        default="manifest.json",
        help="Output path for the signed manifest (default: manifest.json).",
    )
    wrap_parser.add_argument(
        "--input",
        dest="inputs",
        action="append",
        default=[],
        help="Declare an input file or glob. Repeatable. Merged with signrun.yaml inputs:.",
    )
    wrap_parser.add_argument(
        "--output",
        dest="outputs",
        action="append",
        default=[],
        help="Declare an output file or glob. Repeatable. Merged with signrun.yaml outputs:.",
    )
    wrap_parser.add_argument(
        "--declarations",
        default="signrun.yaml",
        help="Path to declarations file (default: signrun.yaml next to script).",
    )
    wrap_parser.add_argument(
        "--allow-no-inputs",
        action="store_true",
        help="Permit a manifest with no declared inputs (limited-record mode).",
    )
    wrap_parser.add_argument(
        "--allow-discovered-outputs",
        action="store_true",
        help="Use cwd-diff for outputs instead of requiring declarations.",
    )
    wrap_parser.add_argument(
        "--allow-unstable-inputs",
        action="store_true",
        help="Emit manifest with unstable_run flag if inputs change mid-execution "
        "(default: refuse).",
    )
    wrap_parser.add_argument(
        "--allow-empty-globs",
        action="store_true",
        help="Permit glob declarations that match zero files (default: error). "
        "Use for legitimate optional-matching cases; default strict mode keeps "
        "every declared pattern accountable for at least one file.",
    )
    wrap_parser.add_argument(
        "--capture-env",
        default=None,
        help="Comma-separated env var names to capture into env_keys "
        "(merged with ~/.signrun/config.yaml allowlist).",
    )
    wrap_parser.add_argument(
        "--include-env-values",
        action="store_true",
        help="Write captured env values to manifest.env.json sidecar (unsigned).",
    )
    wrap_parser.add_argument(
        "--interpreter",
        default=None,
        help="Override the Python interpreter used to run the wrapped script "
        "(default: sys.executable).",
    )
    wrap_parser.add_argument(
        "script_args",
        nargs=argparse.REMAINDER,
        help="Arguments forwarded to the wrapped script. Prefix with -- to separate.",
    )

    # verify
    verify_parser = subparsers.add_parser(
        "verify",
        help="Verify a signed manifest.",
    )
    verify_parser.add_argument("manifest", help="Path to manifest.json to verify.")
    verify_parser.add_argument(
        "--pubkey",
        default=None,
        help="Path to the signer's PEM-encoded public key (out-of-band trust anchor).",
    )
    verify_parser.add_argument(
        "--fingerprint",
        default=None,
        help="Expected signer fingerprint in 'sha256:<64-hex>' format.",
    )
    verify_parser.add_argument(
        "--strict-runtime",
        action="store_true",
        help="Escalate runtime drift (installed packages, lockfile, platform) to hard-fail.",
    )
    verify_parser.add_argument(
        "--allow-untrusted",
        action="store_true",
        help="Downgrade signer-untrusted exit code 1 to 0 (envelope self-consistency only).",
    )
    verify_parser.add_argument(
        "--allow-failed-run",
        action="store_true",
        help="Downgrade trusted-verified failed-run exit code 7 to 0. By default a "
        "verified failure record returns a distinct non-zero exit so automation does "
        "not proceed on a known-failed wrapped run.",
    )
    verify_parser.add_argument(
        "--check-untrusted-artifacts",
        action="store_true",
        help="Hash declared artifacts even when the signer is untrusted. Default: "
        "skip artifact reads on untrusted manifests (defends against attacker-"
        "selected reads within the workspace; see docs/threat-model.md).",
    )

    # inspect
    inspect_parser = subparsers.add_parser(
        "inspect",
        help="Pretty-print a manifest without verifying.",
    )
    inspect_parser.add_argument("manifest", help="Path to manifest.json to inspect.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    try:
        if args.command == "init":
            return _cmd_init(args)
        if args.command == "wrap":
            return _cmd_wrap(args)
        if args.command == "verify":
            return _cmd_verify(args)
        if args.command == "inspect":
            return _cmd_inspect(args)
    except SignrunError as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        print("interrupted.", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 -- last-resort safety net
        print(f"unexpected error: {exc!r}", file=sys.stderr)
        traceback.print_exc(file=sys.stderr)
        return 64

    parser.print_help()
    return 0


# ----- Subcommand handlers -----


def _cmd_init(args: argparse.Namespace) -> int:
    config = load_config()
    priv_path = config.active_private_key_path
    pub_path = config.active_public_key_path

    if (priv_path.exists() or pub_path.exists()) and not args.force:
        print(
            f"error: keypair already exists under {config.keys_dir}. "
            f"Pass --force to overwrite (this is destructive; lost keys cannot sign new manifests).",
            file=sys.stderr,
        )
        return 1

    priv, pub = generate_keypair()
    save_keypair(priv, pub, priv_path, pub_path)
    save_config(config)

    fingerprint = compute_fingerprint(pub)
    fingerprint_path = config.signrun_dir / "PUBKEY_FINGERPRINT.txt"
    fingerprint_path.write_text(fingerprint + "\n")

    print(f"Generated Ed25519 keypair under {config.keys_dir}:")
    print(f"  private: {priv_path}  (mode 0600)")
    print(f"  public:  {pub_path}   (mode 0644)")
    print()
    print(f"Your fingerprint:  {fingerprint}")
    print(f"Saved to:          {fingerprint_path}")
    print()
    print("PUBLISH this fingerprint so verifiers can supply it via --fingerprint:")
    print("  * GitHub profile README (mutable; convenient)")
    print("  * Tagged release commit or pinned git commit (immutable; preferred)")
    print("  * Personal website (mutable; convenient)")
    print()
    print("BACK UP the private key file off-machine. Lost keys cannot sign new")
    print("manifests; old manifests remain verifiable via the embedded pubkey.")
    print()
    print(f"Schema document: {__predicate_type__}")
    return 0


def _cmd_wrap(args: argparse.Namespace) -> int:
    config = load_config()

    # Resolve declarations: file + CLI flags both contribute.
    script_path = Path(args.script).resolve()
    if not script_path.exists():
        print(f"error: script not found at {script_path}", file=sys.stderr)
        return 64

    cwd = Path.cwd().resolve()
    declarations_path = Path(args.declarations)
    if not declarations_path.is_absolute():
        declarations_path = cwd / declarations_path
    file_decls = load_declarations_from_yaml(declarations_path)
    merged = WrapDeclarations(
        inputs=list(file_decls.inputs) + list(args.inputs),
        outputs=list(file_decls.outputs) + list(args.outputs),
    )

    capture_env_keys = list(config.env_capture_allowlist)
    if args.capture_env:
        capture_env_keys.extend(
            k.strip() for k in args.capture_env.split(",") if k.strip()
        )

    options = WrapOptions(
        allow_no_inputs=args.allow_no_inputs,
        allow_discovered_outputs=args.allow_discovered_outputs,
        allow_unstable_inputs=args.allow_unstable_inputs,
        allow_empty_globs=args.allow_empty_globs,
        include_env_values=args.include_env_values,
        capture_env_keys=capture_env_keys,
    )

    private_key = load_private_key(config.active_private_key_path)
    public_key = load_public_key(config.active_public_key_path)

    script_args = list(args.script_args)
    # argparse REMAINDER may include a leading '--' separator; drop it.
    if script_args and script_args[0] == "--":
        script_args = script_args[1:]

    envelope, statement, sidecar_path = wrap(
        script_path=script_path,
        script_args=script_args,
        declarations=merged,
        options=options,
        private_key=private_key,
        public_key=public_key,
        cwd=cwd,
        interpreter=args.interpreter,
        signrun_dir=config.signrun_dir,
        exclude_globs=config.hash_exclude_globs,
    )

    out_path = Path(args.out).resolve()
    out_path.write_text(json.dumps(envelope, indent=2, sort_keys=True, ensure_ascii=False))

    print(f"signrun wrap: wrote manifest to {out_path}")
    if sidecar_path is not None:
        print(f"signrun wrap: env values sidecar at {sidecar_path} (unsigned, NOT part of attestation)")

    # Propagate a non-zero child exit code: the manifest is preserved (it
    # correctly records the failure), but a failed wrapped script must NOT
    # report success to automation.
    child_exit = statement["predicate"]["exit_code"]
    if child_exit != 0:
        print(
            f"signrun wrap: wrapped script exited with code {child_exit}. "
            f"Manifest preserved; signrun exiting with WrapExecutionError ({WrapExecutionError.exit_code}).",
            file=sys.stderr,
        )
        return WrapExecutionError.exit_code
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest).resolve()

    expected_fingerprint = None
    if args.fingerprint:
        # Validate format here so a malformed --fingerprint exits cleanly
        # before any verification work begins.
        parse_fingerprint(args.fingerprint)
        expected_fingerprint = args.fingerprint

    expected_pubkey_path = Path(args.pubkey).resolve() if args.pubkey else None

    result = verify_manifest(
        manifest_path,
        cwd=Path.cwd().resolve(),
        expected_fingerprint=expected_fingerprint,
        expected_pubkey_path=expected_pubkey_path,
        strict_runtime=args.strict_runtime,
        allow_untrusted=args.allow_untrusted,
        allow_failed_run=args.allow_failed_run,
        check_untrusted_artifacts=args.check_untrusted_artifacts,
    )

    _print_verify_result(result)
    return result.exit_code


def _cmd_inspect(args: argparse.Namespace) -> int:
    print(inspect_manifest(Path(args.manifest).resolve()))
    return 0


def _print_verify_result(result) -> None:  # noqa: ANN001 -- VerifyResult, avoid import cycle
    state_label = {
        TrustState.TRUSTED_VERIFIED: "trusted signer verified",
        TrustState.SIGNER_UNTRUSTED: "signature valid, signer untrusted",
        TrustState.SIGNATURE_INVALID: "signature invalid",
    }[result.trust_state]
    print(f"signrun verify: {state_label}")
    print(f"  recomputed fingerprint: {result.recomputed_fingerprint}")
    if result.supplied_fingerprint is not None:
        print(f"  supplied fingerprint:   {result.supplied_fingerprint}")
        if result.supplied_fingerprint != result.recomputed_fingerprint:
            print("  -> ANCHOR MISMATCH (exit 4): supplied != recomputed")

    if result.unstable_run:
        print("  -> UNSTABLE RUN: manifest has capture_coverage.input_stability == 'unstable_run';")
        print("     declared inputs cannot be trusted to match what the script consumed.")

    if result.failed_run:
        print("  -> FAILED RUN RECORD: subject is the synthetic '<execution_failed>' marker;")
        print("     the wrapped script exited non-zero and produced no outputs.")

    if result.artifact_checks_skipped and not result.failed_run:
        print("  -> ARTIFACT CHECKS SKIPPED: signer is untrusted; declared paths NOT hashed.")
        print("     Pass --check-untrusted-artifacts to opt in (allows local reads of paths")
        print("     the manifest names; see docs/threat-model.md).")

    if result.artifact_drifts:
        print(f"  artifact drift ({len(result.artifact_drifts)} entry/entries):")
        for d in result.artifact_drifts:
            print(
                f"    [{d.drift_class}] {d.path} ({d.reason}): "
                f"manifest={d.expected_sha256!r} actual={d.actual_sha256!r}"
            )

    if result.runtime_drifts:
        label = "informational" if not result.strict_runtime else "STRICT FAIL"
        print(f"  runtime drift ({label}, {len(result.runtime_drifts)} field(s)):")
        for d in result.runtime_drifts:
            print(f"    {d.field}: manifest={d.expected!r} current={d.actual!r}")


if __name__ == "__main__":
    raise SystemExit(main())
