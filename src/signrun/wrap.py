"""Subprocess wrapper orchestrator: declared inputs + outputs, tracer, manifest.

Runs the target script under a tracer, then performs a post-execution input
stability check that closes the TOCTOU window on declared inputs and the
entrypoint script.

The wrap flow returns a fully-built DSSE envelope (a dict ready to JSON-encode
to ``manifest.json``). The CLI dispatcher handles disk I/O and the
``signrun.yaml`` declaration file.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from signrun import __predicate_type__, __version__
from signrun.deps import capture_runtime
from signrun.dsse import build_envelope
from signrun.exceptions import (
    InputInstabilityDetected,
    InterpreterUnavailable,
    NoInputsDeclared,
    NoOutputsDeclared,
)
from signrun.glob_rules import is_excluded, walk_cwd
from signrun.hash import merkle_root, sha256_bytes, sha256_file
from signrun.paths import relativize, resolve_under_workspace
from signrun.sign import (
    compute_fingerprint,
    public_key_to_base64_raw,
)
from signrun.statement import build_statement, serialize_statement

PAYLOAD_TYPE = "application/vnd.in-toto+json"
"""DSSE envelope payloadType for in-toto Statements."""

EXECUTION_FAILED_MARKER = "<execution_failed>"
"""Synthetic Statement.subject[0].name used when a wrapped script exits
non-zero AND produces no output files. in-toto requires a non-empty subject;
the marker plus ``predicate.exit_code != 0`` tells verify this is a failure
record, not an attestation of artifacts.
"""


@dataclass
class WrapDeclarations:
    """Declared inputs + outputs from ``signrun.yaml`` or CLI flags.

    Globs are NOT expanded here -- expansion happens in ``wrap()`` so the
    expansion can be recorded in the manifest.
    """

    inputs: list[str] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)


@dataclass
class WrapOptions:
    """Per-run options that modify ``wrap`` behavior."""

    allow_no_inputs: bool = False
    allow_discovered_outputs: bool = False
    allow_unstable_inputs: bool = False
    allow_empty_globs: bool = False
    include_env_values: bool = False
    capture_env_keys: list[str] = field(default_factory=list)


def load_declarations_from_yaml(yaml_path: Path) -> WrapDeclarations:
    """Load ``inputs:`` and ``outputs:`` lists from a ``signrun.yaml`` file.

    Missing file yields an empty WrapDeclarations.
    """
    if not yaml_path.exists():
        return WrapDeclarations()
    raw = yaml.safe_load(yaml_path.read_text()) or {}
    if not isinstance(raw, dict):
        return WrapDeclarations()
    inputs = raw.get("inputs", []) or []
    outputs = raw.get("outputs", []) or []
    return WrapDeclarations(
        inputs=[str(p) for p in inputs if isinstance(p, str)],
        outputs=[str(p) for p in outputs if isinstance(p, str)],
    )


def _is_glob_pattern(pattern: str) -> bool:
    """True if ``pattern`` contains glob metacharacters."""
    return any(ch in pattern for ch in "*?[")


class CapturePathRejected(Exception):
    """Raised by ``_validate_capture_path`` when a candidate path fails the
    capture-side safety checks. Caller maps this to NoInputsDeclared or
    NoOutputsDeclared depending on context.
    """


def _validate_capture_path(path: Path, cwd: Path) -> Path:
    """Enforce wrap-side safety constraints so verify never refuses our output.

    Uses the same resolver as verification
    (:func:`signrun.paths.resolve_under_workspace`), so every captured artifact
    verifies cleanly on its own filesystem. Capture additionally requires the
    path to exist: a declared input or output absent at wrap time is a hard
    error, whereas verify records absence as drift.

    Returns the resolved path on success. Raises ``CapturePathRejected``
    otherwise.
    """
    resolved, error = resolve_under_workspace(path, cwd)
    if error is not None:
        raise CapturePathRejected(error)
    assert resolved is not None
    if not resolved.exists():
        raise CapturePathRejected(f"{path} resolved to {resolved} which does not exist")
    return resolved


def _walk_directory(directory: Path, cwd: Path) -> list[Path]:
    """Walk ``directory`` recursively and raise on the first unsafe entry.

    Directory walks must NOT silently skip symlinks or other unsafe entries: a
    user declaring ``inputs: [data/]`` where ``data/raw.h5`` symlinks to shared
    storage would otherwise get a signed manifest with hidden omissions. Raise
    ``CapturePathRejected`` on the first unsafe entry so the user sees exactly
    what to fix.
    """
    out: list[Path] = []
    for sub in sorted(directory.rglob("*")):
        if sub.is_dir() and not sub.is_symlink():
            continue
        if sub.is_symlink():
            raise CapturePathRejected(
                f"directory walk of {directory} encountered symlink {sub}; "
                f"signrun v0.1 refuses symlinks (see docs/threat-model.md). "
                f"Either remove the symlink, replace it with the target file's "
                f"contents, or declare specific files individually rather than the directory."
            )
        if not sub.is_file():
            raise CapturePathRejected(
                f"directory walk of {directory} encountered non-regular file {sub}; "
                f"signrun refuses FIFOs, devices, sockets, etc. Remove the entry "
                f"or declare specific files individually."
            )
        out.append(_validate_capture_path(sub, cwd))
    return out


def expand_input_patterns(
    patterns: list[str], cwd: Path, *, allow_empty_globs: bool = False
) -> list[Path]:
    """Expand input declarations and validate they resolve pre-execution.

    Returns the sorted list of resolved file paths under ``cwd``.

    Raises ``NoInputsDeclared`` if:

    - A literal (non-glob) declaration does not exist or is not a regular file.
    - A glob declaration matches zero files AND ``allow_empty_globs`` is False
      (a zero-match glob in default mode is a silent omission).

    All resolved paths pass ``_validate_capture_path`` so capture and verify
    stay consistent: every captured artifact verifies without the workspace
    constraint refusing it. Directory declarations are walked recursively.
    """
    expanded: set[Path] = set()
    for pattern in patterns:
        if _is_glob_pattern(pattern):
            matched = list(cwd.glob(pattern))
            if not matched:
                if allow_empty_globs:
                    continue
                raise NoInputsDeclared(
                    f"Declared input pattern {pattern!r} matched no files at "
                    f"wrap time. Fix the pattern, remove the declaration, or "
                    f"pass --allow-empty-globs if optional matching is intended."
                )
            for p in matched:
                try:
                    if p.is_dir():
                        expanded.update(_walk_directory(p, cwd))
                    elif p.is_file():
                        expanded.add(_validate_capture_path(p, cwd))
                except CapturePathRejected as exc:
                    raise NoInputsDeclared(str(exc)) from exc
        else:
            literal = cwd / pattern
            if not literal.exists():
                raise NoInputsDeclared(
                    f"Declared input {pattern!r} does not exist at {literal}. "
                    f"Fix the path or remove the declaration before wrapping."
                )
            try:
                if literal.is_dir() and not literal.is_symlink():
                    expanded.update(_walk_directory(literal, cwd))
                else:
                    expanded.add(_validate_capture_path(literal, cwd))
            except CapturePathRejected as exc:
                raise NoInputsDeclared(str(exc)) from exc
    return sorted(expanded)


def expand_output_patterns_post_run(
    patterns: list[str], cwd: Path
) -> tuple[list[Path], list[str], list[str]]:
    """Expand output declarations after the wrapped script ran.

    Returns ``(resolved_paths, empty_globs, missing_literals)``:

    - ``resolved_paths``: every file matched by the declarations.
    - ``empty_globs``: glob declarations that matched zero files. The caller
      decides whether that is an error (it depends on the script's exit code
      and ``--allow-empty-globs``).
    - ``missing_literals``: literal-path declarations missing post-run. The
      caller raises if the script claimed success.

    All resolved paths pass ``_validate_capture_path`` so the manifest stays
    consistent between capture and verify.
    """
    expanded: set[Path] = set()
    empty_globs: list[str] = []
    missing_literals: list[str] = []
    for pattern in patterns:
        if _is_glob_pattern(pattern):
            matched = list(cwd.glob(pattern))
            if not matched:
                empty_globs.append(pattern)
                continue
            for p in matched:
                try:
                    if p.is_dir():
                        expanded.update(_walk_directory(p, cwd))
                    elif p.is_file():
                        expanded.add(_validate_capture_path(p, cwd))
                except CapturePathRejected:
                    # Caller decides whether to fail or skip; output-side
                    # treats unsafe captures as "missing" for symmetry.
                    missing_literals.append(pattern)
        else:
            literal = cwd / pattern
            if not literal.exists():
                missing_literals.append(pattern)
                continue
            try:
                if literal.is_dir() and not literal.is_symlink():
                    expanded.update(_walk_directory(literal, cwd))
                else:
                    expanded.add(_validate_capture_path(literal, cwd))
            except CapturePathRejected as exc:
                # Name the offending path rather than collapsing to a generic
                # "missing-output" report.
                raise NoOutputsDeclared(
                    f"Declared output {pattern!r} contains an unsafe entry: {exc}"
                ) from exc
    return sorted(expanded), empty_globs, missing_literals


def probe_interpreter(interpreter: str) -> None:
    """Confirm ``interpreter`` can import ``signrun._trace``.

    Raises ``InterpreterUnavailable`` with an actionable error message if the
    target interpreter does not have signrun installed.
    """
    try:
        result = subprocess.run(
            [interpreter, "-c", "import signrun._trace"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise InterpreterUnavailable(
            f"Cannot invoke interpreter {interpreter!r}: {exc}. "
            f"signrun must be installed in the same Python environment as the wrapped pipeline."
        ) from exc
    if result.returncode != 0:
        raise InterpreterUnavailable(
            f"Interpreter {interpreter!r} cannot import signrun._trace. "
            f"Install signrun in that environment: {interpreter} -m pip install signrun"
        )


def capture_git_state(cwd: Path) -> dict[str, str | bool | None]:
    """Best-effort capture of git state for the working directory.

    Returns a dict with ``sha``, ``dirty``, ``remote``. All fields may be
    None if the directory is not a git repository or git is not installed.
    """

    def _git(args: list[str]) -> str | None:
        try:
            result = subprocess.run(
                ["git", *args],
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            return result.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return None

    sha = _git(["rev-parse", "HEAD"])
    if sha is None:
        return {"sha": None, "dirty": None, "remote": None}

    porcelain = _git(["status", "--porcelain"])
    dirty = bool(porcelain) if porcelain is not None else None
    remote = _git(["remote", "get-url", "origin"])

    return {"sha": sha, "dirty": dirty, "remote": remote}


def capture_env_keys(allowlist: list[str], *, include_values: bool) -> tuple[list[str], dict[str, str] | None]:
    """Return ``(captured_keys, sidecar_pairs_or_None)`` for env capture.

    ``captured_keys`` is the subset of ``allowlist`` present in the current
    environment. If ``include_values`` is True, ``sidecar_pairs`` is a dict of
    ``{key: value}`` for those captured keys; else None. The sidecar is
    explicitly NOT signed.
    """
    present_keys = [k for k in allowlist if k in os.environ]
    sidecar = (
        {k: os.environ[k] for k in present_keys} if include_values else None
    )
    return present_keys, sidecar


def hash_files(paths: list[Path]) -> dict[Path, str]:
    """Return ``{path: sha256}`` for each path in ``paths``."""
    return {p: sha256_file(p) for p in paths}


def hash_path_list_for_manifest(
    paths: list[Path], cwd: Path, digests: dict[Path, str] | None = None
) -> list[dict[str, Any]]:
    """Build the manifest representation of a list of paths.

    Each entry: ``{"path": <relative-to-cwd>, "sha256": ..., "size": ...}``.
    Paths outside cwd retain absolute form. When ``digests`` is supplied, its
    precomputed hash is used instead of re-reading the file -- the caller has
    already hashed the same post-run content.
    """
    entries: list[dict[str, Any]] = []
    for p in paths:
        try:
            rel = str(p.relative_to(cwd))
        except ValueError:
            rel = str(p)
        entries.append(
            {
                "path": rel,
                "sha256": digests[p] if digests is not None else sha256_file(p),
                "size": p.stat().st_size,
            }
        )
    return entries


def _new_run_id() -> str:
    """Return a uuidv4 run identifier as a string.

    uuidv7 would be preferable for sortability but is only available in
    Python 3.14+; falling back to uuidv4 keeps cross-version compatibility.
    """
    return str(uuid.uuid4())


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def wrap(  # noqa: PLR0912, PLR0913, PLR0915 -- orchestrator
    *,
    script_path: Path,
    script_args: list[str],
    declarations: WrapDeclarations,
    options: WrapOptions,
    private_key: Any,  # Ed25519PrivateKey; not typed here to avoid hard dep at import
    public_key: Any,  # Ed25519PublicKey
    cwd: Path,
    interpreter: str | None = None,
    signrun_dir: Path | None = None,
    exclude_globs: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], Path | None]:
    """Execute the wrap flow and return ``(envelope, statement, env_sidecar_path)``.

    The caller (CLI) is responsible for writing the envelope to disk and
    surfacing exit codes.

    Raises:
        NoInputsDeclared: declarations.inputs is empty and allow_no_inputs is False.
        NoOutputsDeclared: declarations.outputs is empty and allow_discovered_outputs is False.
        InterpreterUnavailable: target interpreter cannot import signrun._trace.
        InputInstabilityDetected: pre/post hash drift on declared inputs or entrypoint
            and allow_unstable_inputs is False.
    """
    interpreter = interpreter or sys.executable
    signrun_dir = signrun_dir or (Path.home() / ".signrun")
    # When the caller doesn't provide exclude_globs (e.g. programmatic users
    # invoking wrap() directly), fall back to the project-level defaults so
    # .venv/, __pycache__/, node_modules/, etc. are filtered from both cwd
    # snapshots and imported_modules. The CLI passes config.hash_exclude_globs
    # explicitly, which is initialized to DEFAULT_EXCLUDE_GLOBS in config.py.
    if exclude_globs is None:
        from signrun.config import DEFAULT_EXCLUDE_GLOBS
        exclude_globs = list(DEFAULT_EXCLUDE_GLOBS)

    # 1. Validate declarations.
    if not declarations.inputs and not options.allow_no_inputs:
        raise NoInputsDeclared(
            "No declared inputs. Add `inputs:` to signrun.yaml, pass `--input <path>`, "
            "or rerun with `--allow-no-inputs` for a limited-record manifest."
        )
    if not declarations.outputs and not options.allow_discovered_outputs:
        raise NoOutputsDeclared(
            "No declared outputs. Add `outputs:` to signrun.yaml, pass `--output <path>`, "
            "or rerun with `--allow-discovered-outputs` for best-effort cwd-diff output discovery."
        )

    # 2. Expand globs + hash declared inputs and entrypoint (pre-run).
    #    Literal misses + zero-match globs both raise NoInputsDeclared unless
    #    --allow-empty-globs is set. All captured paths pass workspace +
    #    file-type checks so wrap never produces a manifest verify rejects.
    declared_input_paths = expand_input_patterns(
        declarations.inputs, cwd, allow_empty_globs=options.allow_empty_globs
    )
    # Entrypoint must also be under cwd (capture/verify symmetry).
    entrypoint_path = script_path
    try:
        entrypoint_path = _validate_capture_path(script_path, cwd)
    except CapturePathRejected as exc:
        raise NoInputsDeclared(
            f"Script entrypoint {script_path} must be under the working "
            f"directory {cwd.resolve()}: {exc}"
        ) from exc
    pre_input_hashes = hash_files(declared_input_paths)
    pre_entrypoint_hash = sha256_file(entrypoint_path)

    # 3. Pre-run cwd snapshot if discovered-outputs is opted in.
    pre_cwd_inventory: dict[Path, str] = {}
    if options.allow_discovered_outputs:
        pre_cwd_inventory = {
            p.resolve(): sha256_file(p)
            for p in walk_cwd(cwd, exclude_globs)
        }

    # 4. Capture metadata.
    run_id = _new_run_id()
    captured_at = _utc_now_iso()
    git_info = capture_git_state(cwd)
    runtime_info = capture_runtime(cwd=cwd, interpreter=interpreter)
    env_keys, env_sidecar = capture_env_keys(
        options.capture_env_keys, include_values=options.include_env_values
    )

    # 5. Probe interpreter + prepare audit log path.
    probe_interpreter(interpreter)
    run_dir = signrun_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    audit_log_path = run_dir / "audit.jsonl"

    # 6. Spawn the tracer subprocess; stdout/stderr are inherited so the script's output reaches the terminal.
    start_time = time.monotonic()
    child_env = {**os.environ, "SIGNRUN_AUDIT_LOG": str(audit_log_path)}
    completed = subprocess.run(
        [interpreter, "-m", "signrun._trace", "--", str(entrypoint_path), *script_args],
        cwd=cwd,
        env=child_env,
        check=False,
    )
    duration_ms = int((time.monotonic() - start_time) * 1000)
    exit_code = completed.returncode

    # 7. Hash declared outputs (post-run). Literal misses and empty globs are
    #    surfaced separately; if the script claimed success, either category
    #    means the manifest would silently omit a claimed artifact -> hard
    #    error. If the script failed, missing outputs are expected (the
    #    failed-run path below emits a synthetic-marker manifest instead).
    declared_output_paths, empty_globs, missing_outputs = expand_output_patterns_post_run(
        declarations.outputs, cwd
    )
    if exit_code == 0:
        if missing_outputs:
            raise NoOutputsDeclared(
                f"Script exited 0 but declared outputs are missing: {missing_outputs!r}. "
                f"Either the declarations are wrong (typo?) or the script failed silently."
            )
        if empty_globs and not options.allow_empty_globs:
            raise NoOutputsDeclared(
                f"Script exited 0 but declared output patterns matched no files: "
                f"{empty_globs!r}. Fix the pattern, remove the declaration, or pass "
                f"--allow-empty-globs if optional matching is intended."
            )

    # 7.5. Post-execution input stability check.
    post_input_hashes = hash_files(declared_input_paths)
    post_entrypoint_hash = sha256_file(entrypoint_path)
    unstable_paths: list[str] = []
    for p, pre_hash in pre_input_hashes.items():
        post_hash = post_input_hashes.get(p)
        if post_hash != pre_hash:
            try:
                unstable_paths.append(str(p.relative_to(cwd)))
            except ValueError:
                unstable_paths.append(str(p))
    if pre_entrypoint_hash != post_entrypoint_hash:
        try:
            unstable_paths.append(str(entrypoint_path.relative_to(cwd)))
        except ValueError:
            unstable_paths.append(str(entrypoint_path))

    if unstable_paths and not options.allow_unstable_inputs:
        raise InputInstabilityDetected(unstable_paths)

    input_stability = "unstable_run" if unstable_paths else "stable"

    # 8. Discovered outputs (opt-in): new + modified files since pre-run snapshot.
    # Route discovered outputs through _validate_capture_path so the capture/
    # verify contract holds in limited-record mode too. Unsafe entries
    # (symlinks, special files) are silently skipped here -- the user opted into
    # best-effort discovery, so individual unsafe entries are informational
    # rather than blocking. Declared outputs always raise loudly.
    discovered_output_paths: list[Path] = []
    discovered_output_hashes: dict[Path, str] = {}
    if options.allow_discovered_outputs:
        for current_path in walk_cwd(cwd, exclude_globs):
            if current_path.is_symlink() or not current_path.is_file():
                continue
            try:
                resolved = _validate_capture_path(current_path, cwd)
            except CapturePathRejected:
                continue
            pre_hash = pre_cwd_inventory.get(resolved)
            current_hash = sha256_file(resolved)
            if pre_hash != current_hash:
                discovered_output_paths.append(resolved)
                discovered_output_hashes[resolved] = current_hash
        declared_set = set(declared_output_paths)
        discovered_output_paths = sorted(
            {p for p in discovered_output_paths if p not in declared_set}
        )

    # 9. Hash traced modules from audit log. Filter to project-local modules
    #    only -- modules under cwd are the user's own code chain and benefit
    #    from per-file drift detection. Modules outside cwd (stdlib,
    #    site-packages) are NOT recorded here; their identity is captured via
    #    runtime.installed_packages_sha256. This makes the manifest portable
    #    across machines.
    imported_modules = _load_imported_modules(audit_log_path, cwd, exclude_globs=exclude_globs)
    observed_external_reads = _detect_external_reads(audit_log_path, cwd, declared_input_paths)

    # Hash declared outputs once (post-run, stable through manifest build) and
    # reuse for both the subject and the manifest. Discovered outputs were
    # already hashed during detection.
    declared_output_hashes = hash_files(declared_output_paths)
    output_hashes = {**declared_output_hashes, **discovered_output_hashes}

    # Subject = declared outputs by default; discovered outputs if opted in.
    subject_paths = declared_output_paths if declarations.outputs else discovered_output_paths

    if not subject_paths:
        if exit_code != 0:
            # A crashed run commonly produces no output, but in-toto requires a
            # non-empty subject. Emit a synthetic marker that identifies this as
            # a failed-run record so verify skips artifact-drift hashing against
            # a name that doesn't exist on disk.
            subject = [
                {
                    "name": EXECUTION_FAILED_MARKER,
                    "digest": {"sha256": sha256_bytes(b"")},
                }
            ]
        else:
            # Successful run with no outputs is a misconfiguration: declarations
            # were validated above to be non-empty; reaching here means a
            # discovered-outputs run found nothing. Refuse rather than emit a
            # placeholder-subject manifest.
            raise NoOutputsDeclared(
                "No output artifacts to attest. The subject of an in-toto "
                "Statement must be non-empty; signrun refuses to sign a "
                "manifest with no outputs from a successful run."
            )
    else:
        subject = [
            {
                "name": relativize(p, cwd),
                "digest": {"sha256": output_hashes[p]},
            }
            for p in subject_paths
        ]

    # 10. Build predicate + statement + envelope.
    working_dir_root = merkle_root(
        [(str(p.relative_to(cwd)), post_input_hashes[p]) for p in declared_input_paths]
        + [(str(entrypoint_path.relative_to(cwd) if entrypoint_path.is_relative_to(cwd) else entrypoint_path), pre_entrypoint_hash)]
    )

    predicate: dict[str, Any] = {
        "run_id": run_id,
        "captured_at": captured_at,
        "wrapper_version": __version__,
        "command": [str(entrypoint_path), *script_args],
        "working_dir": {
            "path": str(cwd.resolve()),
            "root_sha256": working_dir_root,
        },
        "git": git_info,
        "runtime": runtime_info,
        "code": {
            "entrypoint": {
                "path": relativize(entrypoint_path, cwd),
                "sha256": pre_entrypoint_hash,
            },
            "imported_modules": imported_modules,
        },
        "declared_inputs": hash_path_list_for_manifest(declared_input_paths, cwd, post_input_hashes),
        "declared_outputs": hash_path_list_for_manifest(declared_output_paths, cwd, declared_output_hashes),
        "discovered_outputs": hash_path_list_for_manifest(discovered_output_paths, cwd, discovered_output_hashes),
        "unstable_artifacts": unstable_paths,
        "env_keys": env_keys,
        "env_values_sidecar": "manifest.env.json" if env_sidecar else None,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "parent_refs": [],
        "verification_material": {
            "public_key": {
                "algorithm": "ed25519",
                "key_bytes_base64": public_key_to_base64_raw(public_key),
            }
        },
        "capture_coverage": {
            "inputs": "declared" if declarations.inputs else "none_declared",
            "outputs": "declared" if declarations.outputs else "best_effort_cwd_diff",
            "imports": "sys_audit_python_only",
            "input_stability": input_stability,
            "subprocess_children": "not_captured",
            "external_io": "not_captured",
            "c_extension_io": "not_captured",
            "observed_external_reads": observed_external_reads,
        },
    }

    statement = build_statement(subject, predicate, predicate_type=__predicate_type__)
    payload_bytes = serialize_statement(statement)
    envelope = build_envelope(
        payload_bytes,
        PAYLOAD_TYPE,
        private_key,
        keyid=compute_fingerprint(public_key),
    )

    # Write env sidecar (if any) to ``run_dir`` for the caller to handle.
    sidecar_path = None
    if env_sidecar:
        sidecar_path = run_dir / "manifest.env.json"
        sidecar_path.write_text(json.dumps(env_sidecar, sort_keys=True, indent=2))
        os.chmod(sidecar_path, 0o600)

    return envelope, statement, sidecar_path


# ----- Internals -----


def _load_imported_modules(
    audit_log_path: Path, cwd: Path, *, exclude_globs: list[str] | None = None
) -> list[dict[str, str]]:
    """Read the tracer audit log and hash each PROJECT-LOCAL imported module.

    Only modules whose source file resolves under ``cwd`` are recorded, with
    paths stored relative to ``cwd`` so verification is portable across
    machines. Stdlib and site-packages identity is captured separately via
    ``runtime.installed_packages_sha256``.

    Exclude-glob rules are applied because a virtualenv kept beside the source
    (``.venv/``) lives under ``cwd`` and would otherwise match the "under cwd"
    filter, recording site-packages as project code. Filtering ``.venv/``,
    ``node_modules/``, ``__pycache__/``, etc. keeps the manifest portable.
    """
    if not audit_log_path.exists():
        return []
    try:
        data = json.loads(audit_log_path.read_text())
    except (OSError, json.JSONDecodeError):
        return []

    excludes = list(exclude_globs) if exclude_globs else []
    cwd_resolved = cwd.resolve()
    modules: list[dict[str, str]] = []
    for name, filename in sorted((data.get("imports") or {}).items()):
        if not isinstance(filename, str) or not filename:
            continue
        path = Path(filename)
        if not path.exists() or not path.is_file():
            continue
        try:
            resolved = path.resolve()
        except OSError:
            continue
        # Skip if outside cwd: stdlib / site-packages / system Python.
        try:
            rel = resolved.relative_to(cwd_resolved)
        except ValueError:
            continue
        # Skip if the path is inside an excluded directory (.venv/, __pycache__/,
        # node_modules/, etc.) -- these live "under cwd" but are NOT project code.
        if excludes and is_excluded(rel, excludes, is_dir=False):
            continue
        try:
            digest = sha256_file(resolved)
        except OSError:
            continue
        modules.append({"name": name, "path": str(rel), "sha256": digest})
    return modules


def _detect_external_reads(
    audit_log_path: Path, cwd: Path, declared_inputs: list[Path]
) -> bool:
    """True if the audit log records opens outside cwd and outside declared inputs."""
    if not audit_log_path.exists():
        return False
    try:
        data = json.loads(audit_log_path.read_text())
    except (OSError, json.JSONDecodeError):
        return False

    declared_set = {p.resolve() for p in declared_inputs}
    cwd_resolved = cwd.resolve()
    for entry in data.get("opens") or []:
        file_str = entry.get("file")
        if not isinstance(file_str, str):
            continue
        try:
            path = Path(file_str).resolve()
        except OSError:
            continue
        if path in declared_set:
            continue
        try:
            path.relative_to(cwd_resolved)
        except ValueError:
            return True
    return False
