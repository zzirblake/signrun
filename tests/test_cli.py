"""argparse CLI dispatch + end-to-end smoke."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def _run_cli(
    *args: str,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    expected_returncode: int | None = None,
) -> subprocess.CompletedProcess:
    """Invoke `python -m signrun` with the supplied args."""
    inherited = dict(os.environ)
    if env:
        inherited.update(env)
    result = subprocess.run(
        [sys.executable, "-m", "signrun", *args],
        cwd=cwd,
        env=inherited,
        capture_output=True,
        text=True,
        check=False,
    )
    if expected_returncode is not None:
        assert result.returncode == expected_returncode, (
            f"CLI exit {result.returncode} != {expected_returncode}\n"
            f"stdout: {result.stdout}\nstderr: {result.stderr}"
        )
    return result


def test_help_exits_zero() -> None:
    result = _run_cli("--help", expected_returncode=0)
    assert "signrun" in result.stdout.lower()


def test_version() -> None:
    result = _run_cli("--version", expected_returncode=0)
    assert "0.1.0" in result.stdout


def test_no_command_prints_help() -> None:
    _run_cli(expected_returncode=0)


def test_unknown_subcommand_exits_two() -> None:
    result = _run_cli("nonexistent")
    assert result.returncode == 2  # argparse standard


# ----- init -----


def test_init_creates_keypair_and_fingerprint_file(tmp_path: Path) -> None:
    _run_cli(
        "init",
        env={"HOME": str(tmp_path)},
        expected_returncode=0,
    )
    assert (tmp_path / ".signrun" / "keys" / "default.ed25519").exists()
    assert (tmp_path / ".signrun" / "keys" / "default.ed25519.pub").exists()
    assert (tmp_path / ".signrun" / "PUBKEY_FINGERPRINT.txt").exists()
    fp = (tmp_path / ".signrun" / "PUBKEY_FINGERPRINT.txt").read_text().strip()
    assert fp.startswith("sha256:")
    assert len(fp) == 71


def test_init_refuses_overwrite_without_force(tmp_path: Path) -> None:
    _run_cli("init", env={"HOME": str(tmp_path)}, expected_returncode=0)
    # Second init must refuse.
    result = _run_cli("init", env={"HOME": str(tmp_path)})
    assert result.returncode != 0
    assert "already exists" in result.stderr or "--force" in result.stderr


def test_init_with_force_overwrites(tmp_path: Path) -> None:
    _run_cli("init", env={"HOME": str(tmp_path)}, expected_returncode=0)
    fp1 = (tmp_path / ".signrun" / "PUBKEY_FINGERPRINT.txt").read_text().strip()
    _run_cli("init", "--force", env={"HOME": str(tmp_path)}, expected_returncode=0)
    fp2 = (tmp_path / ".signrun" / "PUBKEY_FINGERPRINT.txt").read_text().strip()
    assert fp1 != fp2


# ----- End-to-end: init -> wrap -> verify -----


def _make_script_fixture(cwd: Path) -> Path:
    script = cwd / "simple.py"
    script.write_text(
        "from pathlib import Path\n"
        "Path('out.txt').write_text(Path('in.txt').read_text().upper())\n"
    )
    (cwd / "in.txt").write_text("hello\n")
    return script


def test_wrap_without_init_emits_missing_key(tmp_path: Path) -> None:
    script = _make_script_fixture(tmp_path)
    (tmp_path / "signrun.yaml").write_text("inputs:\n  - in.txt\noutputs:\n  - out.txt\n")
    result = _run_cli(
        "wrap",
        str(script),
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
    )
    assert result.returncode == 10  # MissingKey


def test_wrap_then_verify_trusted_round_trip(tmp_path: Path) -> None:
    """Full happy-path smoke: init -> wrap -> verify with --fingerprint -> exit 0."""
    # init
    _run_cli("init", env={"HOME": str(tmp_path)}, expected_returncode=0)
    fp = (tmp_path / ".signrun" / "PUBKEY_FINGERPRINT.txt").read_text().strip()

    # stage fixture
    _make_script_fixture(tmp_path)
    (tmp_path / "signrun.yaml").write_text("inputs:\n  - in.txt\noutputs:\n  - out.txt\n")

    # wrap
    _run_cli(
        "wrap",
        "simple.py",
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
        expected_returncode=0,
    )
    manifest_path = tmp_path / "manifest.json"
    assert manifest_path.exists()
    envelope = json.loads(manifest_path.read_text())
    assert envelope["payloadType"] == "application/vnd.in-toto+json"

    # verify trusted (exit 0)
    result_trusted = _run_cli(
        "verify",
        "manifest.json",
        "--fingerprint",
        fp,
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
    )
    assert result_trusted.returncode == 0, result_trusted.stderr
    assert "trusted signer verified" in result_trusted.stdout

    # verify without anchor (exit 1)
    result_untrusted = _run_cli(
        "verify",
        "manifest.json",
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
    )
    assert result_untrusted.returncode == 1
    assert "signer untrusted" in result_untrusted.stdout

    # verify with wrong anchor (exit 4)
    result_mismatch = _run_cli(
        "verify",
        "manifest.json",
        "--fingerprint",
        "sha256:" + "f" * 64,
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
    )
    assert result_mismatch.returncode == 4
    assert "ANCHOR MISMATCH" in result_mismatch.stdout

    # verify with --allow-untrusted downgrades to 0
    result_untrusted_allowed = _run_cli(
        "verify",
        "manifest.json",
        "--allow-untrusted",
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
    )
    assert result_untrusted_allowed.returncode == 0


def test_wrap_without_declarations_errors(tmp_path: Path) -> None:
    """No signrun.yaml + no --input/--output flags should produce NoInputsDeclared."""
    _run_cli("init", env={"HOME": str(tmp_path)}, expected_returncode=0)
    _make_script_fixture(tmp_path)
    result = _run_cli(
        "wrap",
        "simple.py",
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
    )
    assert result.returncode == 14  # NoInputsDeclared


def test_verify_failed_run_exits_7_by_default(tmp_path: Path) -> None:
    """Trusted-verified failed-run records exit 7."""
    _run_cli("init", env={"HOME": str(tmp_path)}, expected_returncode=0)
    fp = (tmp_path / ".signrun" / "PUBKEY_FINGERPRINT.txt").read_text().strip()

    script = tmp_path / "fails.py"
    script.write_text("import sys\nsys.exit(11)\n")
    (tmp_path / "in.txt").write_text("data")
    (tmp_path / "signrun.yaml").write_text("inputs:\n  - in.txt\noutputs:\n  - never.txt\n")

    result = _run_cli(
        "wrap",
        "fails.py",
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
    )
    assert result.returncode == 17  # WrapExecutionError for the wrap call

    verify_result = _run_cli(
        "verify",
        "manifest.json",
        "--fingerprint",
        fp,
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
    )
    assert verify_result.returncode == 7
    assert "FAILED RUN RECORD" in verify_result.stdout

    # --allow-failed-run downgrades to 0.
    verify_allowed = _run_cli(
        "verify",
        "manifest.json",
        "--fingerprint",
        fp,
        "--allow-failed-run",
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
    )
    assert verify_allowed.returncode == 0


def test_wrap_allow_empty_globs_cli_flag(tmp_path: Path) -> None:
    """--allow-empty-globs is wired through argparse.

    Note: argparse REMAINDER consumes everything after the script positional,
    so wrap-level flags MUST appear BEFORE the script (the Unix convention).
    """
    _run_cli("init", env={"HOME": str(tmp_path)}, expected_returncode=0)
    script = tmp_path / "s.py"
    script.write_text("from pathlib import Path\nPath('o.txt').write_text('x')\n")
    (tmp_path / "in.txt").write_text("y")
    (tmp_path / "signrun.yaml").write_text(
        "inputs:\n  - in.txt\n  - optional_*.csv\noutputs:\n  - o.txt\n"
    )

    # Without the flag, the empty glob in inputs errors.
    result_without = _run_cli(
        "wrap",
        "s.py",
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
    )
    assert result_without.returncode == 14  # NoInputsDeclared

    # With the flag (positioned BEFORE the script), wrap succeeds.
    _run_cli(
        "wrap",
        "--allow-empty-globs",
        "s.py",
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
        expected_returncode=0,
    )
    assert (tmp_path / "manifest.json").exists()


def test_wrap_propagates_nonzero_child_exit(tmp_path: Path) -> None:
    """A failed wrapped script must NOT return success at the CLI layer. The
    manifest is preserved (it records the failure) but signrun wrap returns
    WrapExecutionError exit code (17).
    """
    _run_cli("init", env={"HOME": str(tmp_path)}, expected_returncode=0)
    script = tmp_path / "failing.py"
    script.write_text("import sys\nsys.exit(13)\n")
    (tmp_path / "in.txt").write_text("x")
    # Pre-existing output so wrap doesn't fail on NoOutputsDeclared.
    (tmp_path / "out.txt").write_text("placeholder")
    (tmp_path / "signrun.yaml").write_text("inputs:\n  - in.txt\noutputs:\n  - out.txt\n")

    result = _run_cli(
        "wrap",
        "failing.py",
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
    )
    assert result.returncode == 17  # WrapExecutionError
    # Manifest is preserved.
    assert (tmp_path / "manifest.json").exists()
    # Stderr names the child exit code.
    assert "exited with code 13" in result.stderr


def test_wrap_flip_byte_detected_by_verify(tmp_path: Path) -> None:
    """A byte flip in a declared input surfaces as drift at verify."""
    _run_cli("init", env={"HOME": str(tmp_path)}, expected_returncode=0)
    fp = (tmp_path / ".signrun" / "PUBKEY_FINGERPRINT.txt").read_text().strip()
    _make_script_fixture(tmp_path)
    (tmp_path / "signrun.yaml").write_text("inputs:\n  - in.txt\noutputs:\n  - out.txt\n")
    _run_cli(
        "wrap",
        "simple.py",
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
        expected_returncode=0,
    )

    # Flip one byte in the declared input.
    (tmp_path / "in.txt").write_text("HELLO\n")  # different content

    result = _run_cli(
        "verify",
        "manifest.json",
        "--fingerprint",
        fp,
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
    )
    # Drift > trusted: exit 2.
    assert result.returncode == 2
    assert "artifact drift" in result.stdout.lower()
    assert "in.txt" in result.stdout


# ----- verify --fingerprint format validation -----


def test_verify_malformed_fingerprint_exits_before_work(tmp_path: Path) -> None:
    """A malformed fingerprint is rejected with ValueError -> traceback -> non-zero exit."""
    _run_cli("init", env={"HOME": str(tmp_path)}, expected_returncode=0)
    _make_script_fixture(tmp_path)
    (tmp_path / "signrun.yaml").write_text("inputs:\n  - in.txt\noutputs:\n  - out.txt\n")
    _run_cli(
        "wrap",
        "simple.py",
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
        expected_returncode=0,
    )

    result = _run_cli(
        "verify",
        "manifest.json",
        "--fingerprint",
        "not-a-valid-fingerprint",
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
    )
    # parse_fingerprint raises ValueError -> propagates to last-resort handler -> exit 64.
    assert result.returncode != 0


# ----- inspect -----


def test_inspect_prints_envelope_and_statement(tmp_path: Path) -> None:
    _run_cli("init", env={"HOME": str(tmp_path)}, expected_returncode=0)
    _make_script_fixture(tmp_path)
    (tmp_path / "signrun.yaml").write_text("inputs:\n  - in.txt\noutputs:\n  - out.txt\n")
    _run_cli(
        "wrap",
        "simple.py",
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
        expected_returncode=0,
    )

    result = _run_cli(
        "inspect",
        "manifest.json",
        cwd=tmp_path,
        env={"HOME": str(tmp_path)},
        expected_returncode=0,
    )
    assert "=== DSSE Envelope ===" in result.stdout
    assert "=== Decoded Statement ===" in result.stdout
    assert "https://corman.io/signrun/Provenance/v0.1" in result.stdout
