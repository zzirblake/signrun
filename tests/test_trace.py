"""signrun._trace audit-hook subprocess entrypoint."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def _run_tracer(
    *,
    script_path: Path,
    audit_log: Path,
    script_args: list[str] | None = None,
    extra_env: dict[str, str] | None = None,
    expected_returncode: int | None = None,
) -> subprocess.CompletedProcess:
    env = {**(extra_env or {}), "SIGNRUN_AUDIT_LOG": str(audit_log)}
    # Inherit PATH + HOME so subprocess can find the cryptography wheel.
    for inherit_key in ("PATH", "HOME", "PYTHONPATH", "VIRTUAL_ENV"):
        if inherit_key in {*env}:
            continue
        import os

        if inherit_key in os.environ:
            env[inherit_key] = os.environ[inherit_key]

    result = subprocess.run(
        [sys.executable, "-m", "signrun._trace", "--", str(script_path), *(script_args or [])],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if expected_returncode is not None:
        assert result.returncode == expected_returncode, (
            f"tracer exit {result.returncode} != {expected_returncode}\n"
            f"stdout: {result.stdout}\nstderr: {result.stderr}"
        )
    return result


def test_tracer_runs_simple_script_and_captures_imports(tmp_path: Path) -> None:
    script = tmp_path / "simple.py"
    script.write_text("import json\nimport os\nprint('hello')\n")
    audit_log = tmp_path / "audit.json"

    result = _run_tracer(
        script_path=script, audit_log=audit_log, expected_returncode=0
    )
    assert "hello" in result.stdout

    data = json.loads(audit_log.read_text())
    # json + os should appear in the imports map.
    assert "imports" in data and isinstance(data["imports"], dict)
    assert "json" in data["imports"]
    assert "os" in data["imports"]


def test_tracer_propagates_user_script_exit_code(tmp_path: Path) -> None:
    script = tmp_path / "exit42.py"
    script.write_text("import sys\nsys.exit(42)\n")
    audit_log = tmp_path / "audit.json"

    result = _run_tracer(
        script_path=script, audit_log=audit_log, expected_returncode=42
    )
    assert result.returncode == 42
    # Audit log must still exist even on non-zero exit.
    assert audit_log.exists()


def test_tracer_captures_open_calls(tmp_path: Path) -> None:
    data_file = tmp_path / "input.txt"
    data_file.write_text("hello-from-data-file\n")
    script = tmp_path / "reader.py"
    script.write_text(
        f"with open({str(data_file)!r}) as f: print(f.read().strip())\n"
    )
    audit_log = tmp_path / "audit.json"

    _run_tracer(script_path=script, audit_log=audit_log, expected_returncode=0)

    data = json.loads(audit_log.read_text())
    opens = data["opens"]
    assert any(entry["file"] == str(data_file) for entry in opens), (
        f"Expected to find open({data_file!r}) in audit log. opens={opens!r}"
    )


def test_tracer_passes_script_args_through(tmp_path: Path) -> None:
    script = tmp_path / "argv.py"
    script.write_text("import sys\nprint(' '.join(sys.argv[1:]))\n")
    audit_log = tmp_path / "audit.json"

    result = _run_tracer(
        script_path=script,
        audit_log=audit_log,
        script_args=["alpha", "beta", "gamma"],
        expected_returncode=0,
    )
    assert "alpha beta gamma" in result.stdout


def test_tracer_refuses_without_audit_log_env() -> None:
    """If SIGNRUN_AUDIT_LOG isn't set, tracer aborts with exit 2 + actionable error."""
    import os

    env = {k: v for k, v in os.environ.items() if k != "SIGNRUN_AUDIT_LOG"}
    result = subprocess.run(
        [sys.executable, "-m", "signrun._trace", "--", "/nonexistent.py"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "SIGNRUN_AUDIT_LOG" in result.stderr


def test_tracer_handles_user_script_exception(tmp_path: Path) -> None:
    script = tmp_path / "raises.py"
    script.write_text("raise RuntimeError('boom')\n")
    audit_log = tmp_path / "audit.json"

    result = _run_tracer(
        script_path=script, audit_log=audit_log
    )
    # Non-zero exit from the exception.
    assert result.returncode != 0
    # Audit log must still be written (finally clause).
    assert audit_log.exists()
    assert "boom" in result.stderr or "RuntimeError" in result.stderr
