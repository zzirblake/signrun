"""Dependency capture: installed packages, spec, lockfile.

signrun captures three separate fields:

- ``installed_packages_sha256``: hash of ``pip freeze`` output. Resolved
  snapshot. Cross-machine drift expected (platform wheels differ).
- ``dependency_spec_sha256``: hash of ``pyproject.toml`` / ``setup.py`` /
  ``requirements.txt`` -- the INTENT (constraints), not the resolution.
  Cross-machine stable if the spec file is byte-identical.
- ``lockfile``: ``{path, sha256}`` of ``uv.lock`` / ``poetry.lock`` /
  ``Pipfile.lock`` / ``requirements.lock`` if present -- the specified
  resolution. Matching across machines does NOT prove either installed
  from it; only that both see the same lock artifact.

``verify`` reports drift on any of these as INFORMATIONAL (exit 0) unless
``--strict-runtime`` escalates to hard-fail (exit 6).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from signrun.hash import sha256_bytes, sha256_file

DEPENDENCY_SPEC_CANDIDATES: tuple[str, ...] = (
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
)
"""Files probed (in order) for dependency_spec_sha256. First hit wins."""

LOCKFILE_CANDIDATES: tuple[str, ...] = (
    "uv.lock",
    "poetry.lock",
    "Pipfile.lock",
    "requirements.lock",
    "pdm.lock",
)
"""Files probed (in order) for the lockfile field. First hit wins."""


def compute_installed_packages_sha256(*, interpreter: str | None = None) -> str:
    """Run ``pip freeze`` against ``interpreter`` (default sys.executable) and hash output.

    The output is the RESOLVED installed-package snapshot with pinned versions.
    Cross-machine drift is expected (different platform wheels).

    Raises ``subprocess.CalledProcessError`` if ``pip freeze`` fails.
    """
    interpreter = interpreter or sys.executable
    proc = subprocess.run(
        [interpreter, "-m", "pip", "freeze", "--disable-pip-version-check"],
        capture_output=True,
        text=True,
        check=True,
    )
    return sha256_bytes(proc.stdout.encode("utf-8"))


def find_dependency_spec(cwd: Path) -> Path | None:
    """Return the first dependency-spec file present in ``cwd``, or None."""
    for name in DEPENDENCY_SPEC_CANDIDATES:
        candidate = cwd / name
        if candidate.is_file():
            return candidate
    return None


def compute_dependency_spec_sha256(cwd: Path) -> tuple[str, str] | None:
    """Return ``(spec_filename, sha256)`` if a spec file is present, else None.

    The returned filename is the bare filename (e.g. ``"pyproject.toml"``),
    not the full path -- the manifest reader needs only the spec type and
    its hash for cross-machine comparison.
    """
    spec_path = find_dependency_spec(cwd)
    if spec_path is None:
        return None
    return (spec_path.name, sha256_file(spec_path))


def find_lockfile(cwd: Path) -> Path | None:
    """Return the first lockfile present in ``cwd``, or None."""
    for name in LOCKFILE_CANDIDATES:
        candidate = cwd / name
        if candidate.is_file():
            return candidate
    return None


def compute_lockfile_info(cwd: Path) -> dict[str, str] | None:
    """Return ``{"path": filename, "sha256": digest}`` for the lockfile, or None.

    Only the bare filename is stored (not full path) so manifests are
    portable across users' filesystem layouts.
    """
    lockfile_path = find_lockfile(cwd)
    if lockfile_path is None:
        return None
    return {
        "path": lockfile_path.name,
        "sha256": sha256_file(lockfile_path),
    }


def capture_runtime(*, cwd: Path, interpreter: str | None = None) -> dict[str, str | dict[str, str] | None]:
    """Capture all runtime + dependency fields for the manifest predicate.

    Returns a dict ready to be placed at ``predicate.runtime``. Fields:

    - ``python_version``: ``sys.version_info`` of the target interpreter, formatted
      as ``"X.Y.Z"``. When ``interpreter`` overrides ``sys.executable``, the
      version is queried from THAT interpreter.
    - ``platform``: ``sys.platform`` of the target interpreter.
    - ``interpreter_path``: absolute path to the interpreter actually running.
    - ``installed_packages_sha256``: ``pip freeze`` hash (resolved snapshot).
    - ``dependency_spec_sha256``: ``{name, sha256}`` of the detected spec
      file, or None.
    - ``lockfile``: ``{path, sha256}`` of the detected lockfile, or None.
    """
    interpreter = interpreter or sys.executable

    spec_info = compute_dependency_spec_sha256(cwd)
    lockfile_info = compute_lockfile_info(cwd)
    meta = _query_interpreter_metadata(interpreter)

    return {
        "python_version": meta["python_version"],
        "platform": meta["platform"],
        "interpreter_path": str(Path(interpreter).resolve()),
        "installed_packages_sha256": compute_installed_packages_sha256(interpreter=interpreter),
        "dependency_spec_sha256": (
            {"name": spec_info[0], "sha256": spec_info[1]} if spec_info else None
        ),
        "lockfile": lockfile_info,
    }


def _query_interpreter_metadata(interpreter: str) -> dict[str, str]:
    """Ask the target interpreter for its python_version + sys.platform.

    Ensures manifest runtime fields refer to the actual interpreter used to
    execute the wrapped script, not to whatever interpreter signrun itself
    is running on. Critical when ``--interpreter`` overrides ``sys.executable``.

    Raises ``subprocess.CalledProcessError`` if the probe fails.
    """
    if interpreter == sys.executable:
        # Common fast path: no subprocess needed.
        return {
            "python_version": (
                f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
            ),
            "platform": sys.platform,
        }
    probe_code = (
        "import sys, json;"
        " print(json.dumps({"
        "'python_version': '%d.%d.%d' % sys.version_info[:3],"
        "'platform': sys.platform"
        "}))"
    )
    result = subprocess.run(
        [interpreter, "-c", probe_code],
        capture_output=True,
        text=True,
        check=True,
    )
    import json as _json

    return _json.loads(result.stdout)
