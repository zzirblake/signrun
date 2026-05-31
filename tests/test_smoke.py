"""Smoke tests: package importable; version + predicate type defined."""

from __future__ import annotations

import subprocess
import sys


def test_import_signrun() -> None:
    """Package imports without side effects."""
    import signrun

    assert hasattr(signrun, "__version__")
    assert isinstance(signrun.__version__, str)
    assert signrun.__version__ == "0.1.0"


def test_predicate_type_pinned() -> None:
    """The in-toto Statement predicateType URL is pinned to corman.io v0.1."""
    import signrun

    assert signrun.__predicate_type__ == "https://corman.io/signrun/Provenance/v0.1"


def test_cli_help_exits_zero() -> None:
    """`signrun --help` exits 0 via the console-script entrypoint."""
    result = subprocess.run(
        [sys.executable, "-m", "signrun", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "signrun" in result.stdout.lower()


def test_cli_version() -> None:
    """`signrun --version` returns the package version."""
    result = subprocess.run(
        [sys.executable, "-m", "signrun", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert "0.1.0" in result.stdout


def test_cli_no_command_prints_help() -> None:
    """`signrun` with no subcommand prints help and exits 0."""
    result = subprocess.run(
        [sys.executable, "-m", "signrun"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
