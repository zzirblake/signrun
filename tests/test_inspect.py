"""signrun inspect pretty-printer."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from signrun.exceptions import EnvelopeSchemaError
from signrun.inspect import format_manifest, inspect_manifest
from signrun.sign import generate_keypair
from signrun.wrap import WrapDeclarations, WrapOptions, wrap


@pytest.fixture
def keypair():
    return generate_keypair()


def _stage_manifest(tmp_path: Path, keypair) -> Path:
    priv, pub = keypair
    script = tmp_path / "s.py"
    script.write_text("from pathlib import Path\nPath('o.txt').write_text('x')\n")
    (tmp_path / "i.txt").write_text("y")
    envelope, _stmt, _ = wrap(
        script_path=script,
        script_args=[],
        declarations=WrapDeclarations(inputs=["i.txt"], outputs=["o.txt"]),
        options=WrapOptions(),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(envelope, indent=2, sort_keys=True))
    return manifest_path


def test_inspect_renders_known_sections(tmp_path: Path, keypair) -> None:
    manifest_path = _stage_manifest(tmp_path, keypair)
    output = inspect_manifest(manifest_path)
    assert "=== DSSE Envelope ===" in output
    assert "=== Decoded Statement ===" in output
    assert "=== Summary ===" in output
    assert "payloadType:" in output


def test_inspect_includes_predicate_type(tmp_path: Path, keypair) -> None:
    manifest_path = _stage_manifest(tmp_path, keypair)
    output = inspect_manifest(manifest_path)
    assert "https://corman.io/signrun/Provenance/v0.1" in output


def test_inspect_missing_manifest_raises(tmp_path: Path) -> None:
    with pytest.raises(EnvelopeSchemaError):
        inspect_manifest(tmp_path / "absent.json")


def test_inspect_invalid_json_raises(tmp_path: Path) -> None:
    p = tmp_path / "bad.json"
    p.write_text("not json")
    with pytest.raises(EnvelopeSchemaError):
        inspect_manifest(p)


def test_format_manifest_warns_on_invalid_envelope() -> None:
    """A malformed envelope renders a warning at the top, then continues."""
    malformed = {"payloadType": "type", "signatures": []}  # missing payload + empty sigs
    output = format_manifest(malformed)
    assert "WARNING" in output


def test_format_manifest_includes_keyid_when_present(tmp_path: Path, keypair) -> None:
    """When the envelope carries a keyid, the inspector surfaces it (informational)."""
    manifest_path = _stage_manifest(tmp_path, keypair)
    output = inspect_manifest(manifest_path)
    # wrap.py sets keyid = signer's fingerprint by default.
    assert "sha256:" in output
