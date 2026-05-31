"""Audit-hook tracer subprocess entrypoint.

Spawned by ``signrun wrap`` as::

    <interpreter> -m signrun._trace -- <script.py> [args...]

with the environment variable ``SIGNRUN_AUDIT_LOG`` set to a path the tracer
writes to at exit. The hook installs BEFORE the user script runs so all
imports and file opens during execution are captured.

Coverage scope (recorded in the manifest's ``capture_coverage``):

- ``imports``: ``sys.audit('import')`` events trigger for every module load
  the Python interpreter does, including stdlib + third-party. Captured in
  this process only -- subprocess children do NOT inherit the audit hook.
- ``opens``: ``sys.audit('open')`` events trigger for ``builtins.open``,
  ``os.open``, ``io.open``, and most file-API entry points that route
  through Python's ``_io`` layer. C-extension direct ``fopen()`` /
  ``CreateFile()`` calls bypass the hook and are NOT captured (documented
  in ``docs/coverage-limits.md``).

The tracer never enters the signed Statement; the audit log is informational
and lives at ``~/.signrun/runs/<run_id>/audit.jsonl`` for the wrapper to
consult when populating ``code.imported_modules``.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

_AUDIT_LOG_ENV_VAR = "SIGNRUN_AUDIT_LOG"


def _install_hook(record: dict[str, Any]) -> None:
    """Install the sys.audit hook that mutates ``record`` in place.

    The ``import`` event fires only when the import system performs a
    find-and-load -- modules already cached in ``sys.modules`` (e.g. those
    pre-loaded by _trace.py itself) do NOT fire the event. We compensate by
    snapshotting ``sys.modules`` at exit (see ``main`` below); the audit-event
    capture is supplementary and useful primarily for the ``open`` events,
    which are not cacheable.
    """

    def hook(event: str, args: tuple[Any, ...]) -> None:
        if event == "import":
            # args = (module, filename, sys.path, sys.meta_path, sys.path_hooks)
            if len(args) >= 2:
                module_name = args[0]
                filename = args[1]
                if isinstance(module_name, str) and isinstance(filename, str) and filename:
                    record["imports"].setdefault(module_name, filename)
        elif event == "open" and len(args) >= 1:
            # args = (file, mode, flags)
            file_arg = args[0]
            if isinstance(file_arg, (str, bytes)):
                file_str = file_arg.decode("utf-8", errors="replace") if isinstance(file_arg, bytes) else file_arg
                mode = args[1] if len(args) > 1 and isinstance(args[1], str) else ""
                record["opens"].append({"file": file_str, "mode": mode})

    sys.addaudithook(hook)


def _snapshot_sys_modules() -> dict[str, str]:
    """Walk ``sys.modules`` and return ``{name: __file__}`` for every module.

    Captures modules already cached at the time of the call. The wrapper takes
    the union of this with the audit-event capture so cached modules (like
    ``json``, ``os``, etc., pre-loaded by _trace) appear in the manifest's
    ``imported_modules`` list.
    """
    snapshot: dict[str, str] = {}
    for name, mod in list(sys.modules.items()):
        filename = getattr(mod, "__file__", None)
        if isinstance(filename, str) and filename:
            snapshot[name] = filename
    return snapshot


def _parse_argv(argv: list[str]) -> tuple[str, list[str]]:
    """Strip the leading ``--`` separator that the wrapper inserts.

    Returns ``(script_path, script_args)``.
    """
    args = list(argv[1:])
    if args and args[0] == "--":
        args = args[1:]
    if not args:
        print(
            "signrun._trace: missing script argument. "
            "Invoke as `python -m signrun._trace -- <script.py> [args...]`",
            file=sys.stderr,
        )
        raise SystemExit(2)
    return args[0], args[1:]


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for ``python -m signrun._trace``.

    Installs the audit hook, exec's the user script, and writes the audit log
    on exit (including abnormal exit via exception). Returns the user script's
    exit code, or non-zero if the user script raised.
    """
    if argv is None:
        argv = sys.argv

    audit_log_path = os.environ.get(_AUDIT_LOG_ENV_VAR)
    if not audit_log_path:
        # No log path means signrun didn't spawn us; refuse to proceed in case
        # an attacker is trying to abuse the entrypoint.
        print(
            f"signrun._trace: missing required environment variable "
            f"{_AUDIT_LOG_ENV_VAR!r}; this entrypoint is for `signrun wrap` only.",
            file=sys.stderr,
        )
        return 2

    record: dict[str, Any] = {"imports": {}, "opens": []}
    _install_hook(record)

    script_path, script_args = _parse_argv(argv)

    # Configure sys.argv so the user script sees its expected argv.
    sys.argv = [script_path, *script_args]

    exit_code = 0
    try:
        with open(script_path, "rb") as fh:
            source = fh.read()
        code = compile(source, script_path, "exec")
        user_globals: dict[str, Any] = {
            "__name__": "__main__",
            "__file__": script_path,
            "__builtins__": __builtins__,
        }
        exec(code, user_globals)  # noqa: S102 -- intentional dynamic execution; this IS the wrapper
    except SystemExit as exc:
        # Propagate the script's exit code rather than re-raising as our own
        # SystemExit (which would interfere with the finally write).
        code_val = exc.code
        if isinstance(code_val, int):
            exit_code = code_val
        elif code_val is None:
            exit_code = 0
        else:
            print(str(code_val), file=sys.stderr)
            exit_code = 1
    except BaseException as exc:
        print(f"signrun._trace: user script raised: {exc!r}", file=sys.stderr)
        exit_code = 1
    finally:
        # Merge audit-event imports with a final sys.modules snapshot. The
        # snapshot catches cached modules the audit-event capture misses
        # (e.g. anything _trace.py pre-loaded at startup). The audit-event
        # capture remains useful for the open events, which are not cached.
        snapshot = _snapshot_sys_modules()
        for name, filename in snapshot.items():
            record["imports"].setdefault(name, filename)
        try:
            log_path = os.path.dirname(audit_log_path)
            if log_path:
                os.makedirs(log_path, exist_ok=True)
            with open(audit_log_path, "w") as fh:
                json.dump(record, fh, sort_keys=True, ensure_ascii=False)
        except OSError as exc:
            print(
                f"signrun._trace: failed to write audit log at {audit_log_path}: {exc}",
                file=sys.stderr,
            )

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
