"""Dependency capture: installed packages, spec, lockfile."""

from __future__ import annotations

from pathlib import Path

import pytest

from signrun.deps import (
    DEPENDENCY_SPEC_CANDIDATES,
    LOCKFILE_CANDIDATES,
    capture_runtime,
    compute_dependency_spec_sha256,
    compute_installed_packages_sha256,
    compute_lockfile_info,
    find_dependency_spec,
    find_lockfile,
)


def test_dependency_spec_candidates_ordered() -> None:
    """pyproject.toml takes precedence over setup.py over requirements.txt."""
    assert DEPENDENCY_SPEC_CANDIDATES[0] == "pyproject.toml"
    assert "setup.py" in DEPENDENCY_SPEC_CANDIDATES
    assert "requirements.txt" in DEPENDENCY_SPEC_CANDIDATES


def test_lockfile_candidates_include_common_managers() -> None:
    for required in ("uv.lock", "poetry.lock", "Pipfile.lock", "requirements.lock"):
        assert required in LOCKFILE_CANDIDATES


def test_find_dependency_spec_finds_pyproject(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\n")
    assert find_dependency_spec(tmp_path) == tmp_path / "pyproject.toml"


def test_find_dependency_spec_priority(tmp_path: Path) -> None:
    """pyproject.toml wins over both setup.py and requirements.txt when all are present."""
    (tmp_path / "pyproject.toml").write_text("")
    (tmp_path / "setup.py").write_text("")
    (tmp_path / "requirements.txt").write_text("")
    assert find_dependency_spec(tmp_path) == tmp_path / "pyproject.toml"


def test_find_dependency_spec_falls_back(tmp_path: Path) -> None:
    """When pyproject.toml is missing, the next candidate wins."""
    (tmp_path / "setup.py").write_text("")
    (tmp_path / "requirements.txt").write_text("")
    assert find_dependency_spec(tmp_path) == tmp_path / "setup.py"


def test_find_dependency_spec_returns_none_when_absent(tmp_path: Path) -> None:
    assert find_dependency_spec(tmp_path) is None


def test_compute_dependency_spec_sha256_returns_name_and_hash(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\n")
    result = compute_dependency_spec_sha256(tmp_path)
    assert result is not None
    name, digest = result
    assert name == "pyproject.toml"
    assert len(digest) == 64
    assert all(c in "0123456789abcdef" for c in digest)


def test_compute_dependency_spec_sha256_none_when_absent(tmp_path: Path) -> None:
    assert compute_dependency_spec_sha256(tmp_path) is None


def test_find_lockfile_uv_priority(tmp_path: Path) -> None:
    (tmp_path / "uv.lock").write_text("")
    (tmp_path / "poetry.lock").write_text("")
    assert find_lockfile(tmp_path) == tmp_path / "uv.lock"


def test_find_lockfile_none_when_absent(tmp_path: Path) -> None:
    assert find_lockfile(tmp_path) is None


def test_compute_lockfile_info(tmp_path: Path) -> None:
    (tmp_path / "uv.lock").write_text("version=1\n[packages]\n")
    info = compute_lockfile_info(tmp_path)
    assert info is not None
    assert info["path"] == "uv.lock"
    assert len(info["sha256"]) == 64


def test_compute_installed_packages_sha256_runs() -> None:
    """``pip freeze`` succeeds against the current interpreter and yields a stable hash.

    The exact hash depends on the test environment; we only assert that the
    returned value is a well-formed sha256 hex digest.
    """
    digest = compute_installed_packages_sha256()
    assert isinstance(digest, str)
    assert len(digest) == 64
    assert all(c in "0123456789abcdef" for c in digest)


def test_capture_runtime_returns_required_fields(tmp_path: Path) -> None:
    info = capture_runtime(cwd=tmp_path)
    assert "python_version" in info
    assert "platform" in info
    assert "interpreter_path" in info
    assert "installed_packages_sha256" in info
    # dependency_spec_sha256 and lockfile are both None for an empty cwd.
    assert info["dependency_spec_sha256"] is None
    assert info["lockfile"] is None


def test_capture_runtime_with_spec_and_lockfile(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\n")
    (tmp_path / "uv.lock").write_text("version=1\n")
    info = capture_runtime(cwd=tmp_path)
    assert isinstance(info["dependency_spec_sha256"], dict)
    assert info["dependency_spec_sha256"]["name"] == "pyproject.toml"
    assert isinstance(info["lockfile"], dict)
    assert info["lockfile"]["path"] == "uv.lock"


@pytest.mark.parametrize(
    "name",
    ["pyproject.toml", "setup.py", "setup.cfg", "requirements.txt"],
)
def test_all_dependency_spec_candidates_discoverable(name: str, tmp_path: Path) -> None:
    (tmp_path / name).write_text("placeholder")
    found = find_dependency_spec(tmp_path)
    assert found is not None and found.name == name


def test_query_interpreter_metadata_fast_path() -> None:
    """When interpreter == sys.executable, no subprocess is spawned (fast path)."""
    import sys

    from signrun.deps import _query_interpreter_metadata

    meta = _query_interpreter_metadata(sys.executable)
    expected_version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    assert meta["python_version"] == expected_version
    assert meta["platform"] == sys.platform


def test_query_interpreter_metadata_via_subprocess() -> None:
    """When interpreter != sys.executable, metadata is queried via subprocess.

    Runtime fields must reflect the target interpreter, not the parent. We
    can't easily test against a DIFFERENT interpreter in CI, but we can confirm
    the subprocess path returns the same result as the fast path when given a
    different (but equivalent) string referring to the same binary.
    """
    import os
    import sys

    from signrun.deps import _query_interpreter_metadata

    # Resolve sys.executable to a different string form (absolute path) to
    # exercise the subprocess branch.
    target = os.path.realpath(sys.executable)
    if target == sys.executable:
        pytest.skip("Cannot construct a different-string form of sys.executable on this system.")

    meta = _query_interpreter_metadata(target)
    expected_version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    assert meta["python_version"] == expected_version
    assert meta["platform"] == sys.platform
