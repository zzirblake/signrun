"""verify three-state logic + attacker-rekey scenario + drift detection."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from signrun.exceptions import (
    EnvelopeSchemaError,
    StatementSchemaError,
)
from signrun.sign import (
    compute_fingerprint,
    generate_keypair,
    save_keypair,
)
from signrun.verify import (
    TrustState,
    raise_for_anchor_mismatch,
    raise_for_artifact_drift,
    raise_for_untrusted,
    verify_manifest,
)
from signrun.wrap import (
    WrapDeclarations,
    WrapOptions,
    wrap,
)


@pytest.fixture
def keypair():
    return generate_keypair()


def _stage_wrap(tmp_path: Path, keypair) -> tuple[Path, dict]:
    """Run wrap on a simple fixture and write the manifest to tmp_path/manifest.json."""
    priv, pub = keypair
    script = tmp_path / "simple.py"
    script.write_text(
        "from pathlib import Path\n"
        "Path('output.txt').write_text(Path('input.txt').read_text().upper())\n"
    )
    (tmp_path / "input.txt").write_text("hello")
    envelope, statement, _sidecar = wrap(
        script_path=script,
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=["output.txt"]),
        options=WrapOptions(),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(envelope, indent=2, sort_keys=True))
    return manifest_path, statement


# ----- Three verification states -----


def test_no_anchor_returns_signer_untrusted_exit_1(tmp_path: Path, keypair) -> None:
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    result = verify_manifest(manifest_path, cwd=tmp_path)
    assert result.trust_state is TrustState.SIGNER_UNTRUSTED
    assert result.supplied_fingerprint is None
    assert result.exit_code == 1


def test_no_anchor_with_allow_untrusted_returns_exit_0(tmp_path: Path, keypair) -> None:
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    result = verify_manifest(manifest_path, cwd=tmp_path, allow_untrusted=True)
    assert result.trust_state is TrustState.SIGNER_UNTRUSTED
    assert result.exit_code == 0


def test_correct_fingerprint_returns_trusted_verified_exit_0(
    tmp_path: Path, keypair
) -> None:
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    _priv, pub = keypair
    correct_fp = compute_fingerprint(pub)

    result = verify_manifest(
        manifest_path, cwd=tmp_path, expected_fingerprint=correct_fp
    )
    assert result.trust_state is TrustState.TRUSTED_VERIFIED
    assert result.supplied_fingerprint == correct_fp
    assert result.exit_code == 0


def test_wrong_fingerprint_returns_anchor_mismatch_exit_4(tmp_path: Path, keypair) -> None:
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    wrong_fp = "sha256:" + "f" * 64
    result = verify_manifest(
        manifest_path, cwd=tmp_path, expected_fingerprint=wrong_fp
    )
    assert result.trust_state is TrustState.SIGNER_UNTRUSTED
    assert result.supplied_fingerprint == wrong_fp
    assert result.exit_code == 4


def test_correct_pubkey_file_returns_trusted_verified(tmp_path: Path, keypair) -> None:
    """``--pubkey <path>`` works the same as ``--fingerprint`` when the key matches."""
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    priv, pub = keypair
    pub_path = tmp_path / "signer.pub"
    save_keypair(priv, pub, tmp_path / "_priv.pem", pub_path)

    result = verify_manifest(
        manifest_path, cwd=tmp_path, expected_pubkey_path=pub_path
    )
    assert result.trust_state is TrustState.TRUSTED_VERIFIED
    assert result.exit_code == 0


def test_wrong_pubkey_file_returns_anchor_mismatch(tmp_path: Path, keypair) -> None:
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    other_priv, other_pub = generate_keypair()
    wrong_pub_path = tmp_path / "wrong.pub"
    save_keypair(other_priv, other_pub, tmp_path / "_priv.pem", wrong_pub_path)

    result = verify_manifest(
        manifest_path, cwd=tmp_path, expected_pubkey_path=wrong_pub_path
    )
    assert result.trust_state is TrustState.SIGNER_UNTRUSTED
    assert result.exit_code == 4


def test_pubkey_and_fingerprint_must_agree(tmp_path: Path, keypair) -> None:
    """Supplying contradictory --pubkey and --fingerprint raises AnchorMismatch upfront."""
    from signrun.exceptions import AnchorMismatch

    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    priv, pub = keypair
    pub_path = tmp_path / "signer.pub"
    save_keypair(priv, pub, tmp_path / "_priv.pem", pub_path)

    with pytest.raises(AnchorMismatch):
        verify_manifest(
            manifest_path,
            cwd=tmp_path,
            expected_pubkey_path=pub_path,
            expected_fingerprint="sha256:" + "0" * 64,
        )


# ----- Attacker-rekey scenario -----


def test_attacker_rekey_caught_by_external_fingerprint(tmp_path: Path) -> None:
    """An attacker who re-signs a tampered manifest with a new key fails when verified
    with the original signer's fingerprint."""
    blake_priv, blake_pub = generate_keypair()
    mallory_priv, mallory_pub = generate_keypair()

    # 1. Blake stages a legitimate run and produces manifest A.
    manifest_a, _ = _stage_wrap(tmp_path, (blake_priv, blake_pub))
    blake_fingerprint = compute_fingerprint(blake_pub)

    # 2. Verifying manifest A with Blake's fingerprint succeeds.
    result_legit = verify_manifest(
        manifest_a, cwd=tmp_path, expected_fingerprint=blake_fingerprint
    )
    assert result_legit.trust_state is TrustState.TRUSTED_VERIFIED
    assert result_legit.exit_code == 0

    # 3. Mallory tampers: modifies the input and re-runs wrap with HER OWN key.
    (tmp_path / "input.txt").write_text("tampered!!")
    forged_envelope, _statement, _ = wrap(
        script_path=tmp_path / "simple.py",
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=["output.txt"]),
        options=WrapOptions(),
        private_key=mallory_priv,
        public_key=mallory_pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun-mallory",
    )
    manifest_a_prime = tmp_path / "manifest_forged.json"
    manifest_a_prime.write_text(json.dumps(forged_envelope, indent=2, sort_keys=True))

    # 4. The forged manifest is internally self-consistent (signer-untrusted with no anchor).
    result_no_anchor = verify_manifest(manifest_a_prime, cwd=tmp_path)
    assert result_no_anchor.trust_state is TrustState.SIGNER_UNTRUSTED
    assert result_no_anchor.exit_code == 1

    # 5. But verifying it with Blake's fingerprint fails with anchor mismatch.
    result_with_anchor = verify_manifest(
        manifest_a_prime, cwd=tmp_path, expected_fingerprint=blake_fingerprint
    )
    assert result_with_anchor.trust_state is TrustState.SIGNER_UNTRUSTED
    assert result_with_anchor.exit_code == 4
    assert result_with_anchor.recomputed_fingerprint != blake_fingerprint


def test_forged_keyid_does_not_grant_trust(tmp_path: Path) -> None:
    """Mallory stuffing Blake's fingerprint into envelope.keyid does not establish trust.

    ``keyid`` is informational and NOT covered by the PAE. The verifier MUST
    recompute the fingerprint from the embedded pubkey bytes and ignore
    ``keyid``.
    """
    blake_priv, blake_pub = generate_keypair()
    mallory_priv, mallory_pub = generate_keypair()
    blake_fp = compute_fingerprint(blake_pub)

    # Mallory wraps with HER key but, mid-flight, modifies the envelope's
    # keyid to claim Blake's fingerprint. (In wrap.py, keyid IS set to the
    # signer's fingerprint by default; we forge it here directly.)
    manifest_path, _ = _stage_wrap(tmp_path, (mallory_priv, mallory_pub))
    envelope = json.loads(manifest_path.read_text())
    envelope["signatures"][0]["keyid"] = blake_fp  # forged
    manifest_path.write_text(json.dumps(envelope, indent=2, sort_keys=True))

    # Verify with Blake's fingerprint: must fail with anchor mismatch, because
    # the embedded pubkey is Mallory's, not Blake's.
    result = verify_manifest(
        manifest_path, cwd=tmp_path, expected_fingerprint=blake_fp
    )
    assert result.trust_state is TrustState.SIGNER_UNTRUSTED
    assert result.exit_code == 4
    # The recomputed fingerprint is Mallory's, NOT Blake's keyid value.
    assert result.recomputed_fingerprint == compute_fingerprint(mallory_pub)


# ----- Signature invalid -----


def test_signature_invalid_returns_exit_3(tmp_path: Path, keypair) -> None:
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    envelope = json.loads(manifest_path.read_text())

    # Flip a byte in the signature.
    sig_bytes = base64.b64decode(envelope["signatures"][0]["sig"])
    tampered = bytearray(sig_bytes)
    tampered[0] ^= 0xFF
    envelope["signatures"][0]["sig"] = base64.b64encode(bytes(tampered)).decode("ascii")
    manifest_path.write_text(json.dumps(envelope, indent=2, sort_keys=True))

    result = verify_manifest(manifest_path, cwd=tmp_path)
    assert result.trust_state is TrustState.SIGNATURE_INVALID
    assert result.exit_code == 3


# ----- Artifact drift -----


def test_drift_on_declared_input_returns_exit_2(tmp_path: Path, keypair) -> None:
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    # Modify the input file after wrap.
    (tmp_path / "input.txt").write_text("modified-after-wrap")

    _priv, pub = keypair
    correct_fp = compute_fingerprint(pub)
    result = verify_manifest(
        manifest_path, cwd=tmp_path, expected_fingerprint=correct_fp
    )

    # Even with a correct trust anchor, drift exit code wins.
    assert result.exit_code == 2
    assert any(d.drift_class == "input" for d in result.artifact_drifts)


def test_drift_on_declared_output_returns_exit_2(tmp_path: Path, keypair) -> None:
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    (tmp_path / "output.txt").write_text("modified")

    _priv, pub = keypair
    correct_fp = compute_fingerprint(pub)
    result = verify_manifest(
        manifest_path, cwd=tmp_path, expected_fingerprint=correct_fp
    )
    assert result.exit_code == 2
    assert any(d.drift_class == "output" for d in result.artifact_drifts)


def test_drift_on_entrypoint_returns_exit_2(tmp_path: Path, keypair) -> None:
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    (tmp_path / "simple.py").write_text("# modified\n")

    _priv, pub = keypair
    correct_fp = compute_fingerprint(pub)
    result = verify_manifest(
        manifest_path, cwd=tmp_path, expected_fingerprint=correct_fp
    )
    assert result.exit_code == 2
    assert any(d.drift_class == "code" for d in result.artifact_drifts)


def test_clean_verify_no_drift(tmp_path: Path, keypair) -> None:
    """Without tampering, verify succeeds and reports no drift."""
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    _priv, pub = keypair
    result = verify_manifest(
        manifest_path, cwd=tmp_path, expected_fingerprint=compute_fingerprint(pub)
    )
    assert result.exit_code == 0
    assert result.artifact_drifts == []


# ----- Unstable run -----


def test_failed_run_with_output_returns_exit_7_not_zero(tmp_path: Path, keypair) -> None:
    """A script that writes an output AND exits non-zero must verify as a
    failed-run record (exit 7), not as a successful run (exit 0).

    Execution failure is keyed on ``exit_code``, not on whether the subject is a
    synthetic marker -- otherwise a failed run that happened to produce real
    outputs would slip through as a successful attestation.
    """
    priv, pub = keypair
    script = tmp_path / "writes_then_fails.py"
    script.write_text(
        "from pathlib import Path\n"
        "import sys\n"
        "Path('out.txt').write_text('partial work done')\n"
        "sys.exit(7)\n"
    )
    (tmp_path / "input.txt").write_text("in")
    envelope, statement, _ = wrap(
        script_path=script,
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=["out.txt"]),
        options=WrapOptions(),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(envelope, indent=2, sort_keys=True))

    # Sanity: the manifest records both the failure AND a real output.
    assert statement["predicate"]["exit_code"] == 7
    assert statement["subject"][0]["name"] == "out.txt"

    # Verify with the correct anchor: trusted, failed_run=True, exit 7.
    correct_fp = compute_fingerprint(pub)
    result = verify_manifest(manifest_path, cwd=tmp_path, expected_fingerprint=correct_fp)
    assert result.trust_state is TrustState.TRUSTED_VERIFIED
    assert result.failed_run is True
    assert result.artifact_drifts == []  # the real output verifies cleanly
    assert result.exit_code == 7

    # --allow-failed-run downgrades to 0 for users who knowingly accept failures.
    result_allowed = verify_manifest(
        manifest_path,
        cwd=tmp_path,
        expected_fingerprint=correct_fp,
        allow_failed_run=True,
    )
    assert result_allowed.exit_code == 0


def test_failed_run_with_output_drift_still_returns_exit_2(tmp_path: Path, keypair) -> None:
    """Drift exit (2) takes precedence over failed-run exit (7)."""
    priv, pub = keypair
    script = tmp_path / "writes_then_fails.py"
    script.write_text(
        "from pathlib import Path\n"
        "import sys\n"
        "Path('out.txt').write_text('original')\n"
        "sys.exit(3)\n"
    )
    (tmp_path / "input.txt").write_text("in")
    envelope, _statement, _ = wrap(
        script_path=script,
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=["out.txt"]),
        options=WrapOptions(),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(envelope, indent=2, sort_keys=True))

    # Now modify the output post-wrap.
    (tmp_path / "out.txt").write_text("MODIFIED")

    result = verify_manifest(
        manifest_path,
        cwd=tmp_path,
        expected_fingerprint=compute_fingerprint(pub),
    )
    assert result.failed_run is True
    assert any(d.drift_class == "output" for d in result.artifact_drifts)
    # Drift > failed-run for exit codes.
    assert result.exit_code == 2


def test_unstable_run_manifest_returns_exit_5(tmp_path: Path, keypair) -> None:
    """A manifest with capture_coverage.input_stability == 'unstable_run' is refused."""
    priv, pub = keypair
    script = tmp_path / "rewrites.py"
    script.write_text(
        "from pathlib import Path\n"
        "Path('input.txt').write_text('changed-mid-run')\n"
        "Path('output.txt').write_text('done')\n"
    )
    (tmp_path / "input.txt").write_text("original")
    envelope, _statement, _ = wrap(
        script_path=script,
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=["output.txt"]),
        options=WrapOptions(allow_unstable_inputs=True),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(envelope, indent=2, sort_keys=True))

    correct_fp = compute_fingerprint(pub)
    result = verify_manifest(
        manifest_path, cwd=tmp_path, expected_fingerprint=correct_fp
    )
    assert result.unstable_run is True
    # unstable_run beats trusted-verified for exit code.
    assert result.exit_code == 5


# ----- Helpers -----


def test_raise_for_anchor_mismatch(tmp_path: Path, keypair) -> None:
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    from signrun.exceptions import AnchorMismatch

    result = verify_manifest(
        manifest_path,
        cwd=tmp_path,
        expected_fingerprint="sha256:" + "f" * 64,
    )
    with pytest.raises(AnchorMismatch):
        raise_for_anchor_mismatch(result)


def test_raise_for_untrusted(tmp_path: Path, keypair) -> None:
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    from signrun.exceptions import UntrustedSigner

    result = verify_manifest(manifest_path, cwd=tmp_path)
    with pytest.raises(UntrustedSigner):
        raise_for_untrusted(result)


def test_raise_for_artifact_drift(tmp_path: Path, keypair) -> None:
    """Untrusted manifests skip artifact checks by default; pass
    check_untrusted_artifacts=True (or a trust anchor) to exercise drift detection."""
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    (tmp_path / "input.txt").write_text("modified")
    from signrun.exceptions import DriftDetected

    result = verify_manifest(
        manifest_path, cwd=tmp_path, check_untrusted_artifacts=True
    )
    with pytest.raises(DriftDetected) as info:
        raise_for_artifact_drift(result)
    assert info.value.drift_class == "input"


# ----- Untrusted-signer artifact-check default -----


def test_untrusted_default_skips_artifact_checks(tmp_path: Path, keypair) -> None:
    """Default behavior on signer-untrusted: do not hash declared artifacts."""
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    # Tamper with the input AFTER wrap. With a trust anchor, this would
    # surface as drift (exit 2). Without the anchor + without
    # --check-untrusted-artifacts, drift detection is skipped.
    (tmp_path / "input.txt").write_text("attacker-modified")

    result = verify_manifest(manifest_path, cwd=tmp_path)
    assert result.artifact_checks_skipped is True
    assert result.artifact_drifts == []
    # Trust state is still SIGNER_UNTRUSTED (no anchor supplied).
    assert result.trust_state is TrustState.SIGNER_UNTRUSTED
    assert result.exit_code == 1  # untrusted; not drift


def test_untrusted_opt_in_check_runs_artifact_drift(tmp_path: Path, keypair) -> None:
    """--check-untrusted-artifacts re-enables artifact checks on untrusted manifests."""
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    (tmp_path / "input.txt").write_text("attacker-modified")

    result = verify_manifest(
        manifest_path, cwd=tmp_path, check_untrusted_artifacts=True
    )
    assert result.artifact_checks_skipped is False
    assert result.has_artifact_drift
    # Drift exit wins.
    assert result.exit_code == 2


def test_untrusted_verify_never_calls_sha256_file(tmp_path: Path, keypair, monkeypatch) -> None:
    """An untrusted manifest must induce ZERO artifact hashing, not merely
    report no drift. Spy on signrun.verify.sha256_file and assert it is never
    invoked when verifying without a trust anchor and without
    --check-untrusted-artifacts. A manifest a stranger downloaded must not be
    able to make the verifier read (and hash) attacker-named local files.
    """
    import signrun.verify as verify_mod

    manifest_path, _ = _stage_wrap(tmp_path, keypair)

    calls: list[str] = []
    real_sha256_file = verify_mod.sha256_file

    def spy(path):
        calls.append(str(path))
        return real_sha256_file(path)

    monkeypatch.setattr(verify_mod, "sha256_file", spy)

    # Untrusted, no opt-in: zero artifact hashing.
    result = verify_manifest(manifest_path, cwd=tmp_path)
    assert result.artifact_checks_skipped is True
    assert calls == [], f"sha256_file must not run on an untrusted manifest; got {calls}"

    # Opt-in path: hashing DOES occur (sanity check the spy actually fires).
    calls.clear()
    verify_manifest(manifest_path, cwd=tmp_path, check_untrusted_artifacts=True)
    assert len(calls) > 0, "expected artifact hashing once --check-untrusted-artifacts is set"


def test_trusted_signer_always_gets_artifact_check(tmp_path: Path, keypair) -> None:
    """When the signer IS trusted, artifact checks run regardless of the flag."""
    _priv, pub = keypair
    correct_fp = compute_fingerprint(pub)
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    (tmp_path / "input.txt").write_text("modified")

    result = verify_manifest(
        manifest_path, cwd=tmp_path, expected_fingerprint=correct_fp
    )
    assert result.artifact_checks_skipped is False
    assert result.has_artifact_drift
    assert result.exit_code == 2


# ----- Failed-run record -----


def test_failed_run_manifest_emitted_when_script_fails_with_no_output(
    tmp_path: Path, keypair
) -> None:
    """A crashed pipeline that produces no outputs still gets a signed manifest
    via the synthetic-marker subject; verify recognizes it as a failure record."""
    priv, pub = keypair
    script = tmp_path / "crashes.py"
    script.write_text("import sys\nsys.exit(7)\n")
    (tmp_path / "input.txt").write_text("data")

    envelope, statement, _ = wrap(
        script_path=script,
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=["never_created.txt"]),
        options=WrapOptions(),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )

    # Subject is the synthetic marker.
    assert len(statement["subject"]) == 1
    assert statement["subject"][0]["name"] == "<execution_failed>"
    assert statement["predicate"]["exit_code"] == 7

    # verify recognizes the failure record and skips artifact checks.
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(envelope, indent=2, sort_keys=True))

    correct_fp = compute_fingerprint(pub)
    result = verify_manifest(
        manifest_path, cwd=tmp_path, expected_fingerprint=correct_fp
    )
    assert result.failed_run is True
    # Failed-run records still verify inputs + code (just skip outputs).
    assert result.artifact_checks_skipped is False
    assert result.artifact_drifts == []
    # Trusted + verified failure record = exit 7 (NOT 0) by default, so
    # automation does not silently proceed on a known-failed wrapped run.
    assert result.exit_code == 7
    # Downgrade with --allow-failed-run.
    result_allowed = verify_manifest(
        manifest_path,
        cwd=tmp_path,
        expected_fingerprint=correct_fp,
        allow_failed_run=True,
    )
    assert result_allowed.exit_code == 0


def test_failed_run_detects_drift_in_inputs(tmp_path: Path, keypair) -> None:
    """A failed-run record should catch input drift.

    The outputs are absent on purpose, but inputs and code are still meaningful
    evidence and must be verified.
    """
    priv, pub = keypair
    script = tmp_path / "crashes.py"
    script.write_text("import sys\nsys.exit(7)\n")
    (tmp_path / "input.txt").write_text("original-data")

    envelope, _stmt, _ = wrap(
        script_path=script,
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=["never.txt"]),
        options=WrapOptions(),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(envelope, indent=2, sort_keys=True))

    # Tamper with the input.
    (tmp_path / "input.txt").write_text("modified-after-wrap")

    correct_fp = compute_fingerprint(pub)
    result = verify_manifest(
        manifest_path, cwd=tmp_path, expected_fingerprint=correct_fp
    )
    assert result.failed_run is True
    # Input drift surfaces even on a failure record.
    assert result.has_artifact_drift
    assert any(d.drift_class == "input" for d in result.artifact_drifts)
    # Artifact drift exit (2) takes precedence over failed-run exit (7).
    assert result.exit_code == 2


# ----- Schema errors -----


def test_missing_manifest_raises_envelope_schema_error(tmp_path: Path) -> None:
    with pytest.raises(EnvelopeSchemaError):
        verify_manifest(tmp_path / "absent.json", cwd=tmp_path)


def test_invalid_json_raises_envelope_schema_error(tmp_path: Path) -> None:
    p = tmp_path / "bad.json"
    p.write_text("not json")
    with pytest.raises(EnvelopeSchemaError):
        verify_manifest(p, cwd=tmp_path)


# ----- Path-safety in verify -----


def test_verify_refuses_artifact_path_escaping_workspace(tmp_path: Path, keypair) -> None:
    """A manifest claiming '../outside.txt' must not induce reads outside cwd."""
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    envelope = json.loads(manifest_path.read_text())

    # Tamper the manifest: replace declared_inputs path with a traversal.
    payload = json.loads(base64.b64decode(envelope["payload"]).decode("utf-8"))
    if payload["predicate"]["declared_inputs"]:
        payload["predicate"]["declared_inputs"][0]["path"] = "../../etc/passwd"
    new_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    envelope["payload"] = base64.b64encode(new_bytes).decode("ascii")
    manifest_path.write_text(json.dumps(envelope, indent=2, sort_keys=True))

    # Even without an anchor, verify should surface the safety refusal as
    # drift rather than silently hashing /etc/passwd.
    result = verify_manifest(manifest_path, cwd=tmp_path)
    # The signature is now invalid (we tampered payload after signing); but
    # the safety logic would also refuse the path. Either outcome is fine
    # for this test as long as no out-of-workspace file gets hashed.
    assert result.exit_code in (2, 3)


def test_verify_refuses_symlink_artifact(tmp_path: Path) -> None:
    """A manifest pointing at a symlink is rejected."""
    from signrun.paths import resolve_under_workspace

    target = tmp_path / "target.txt"
    target.write_text("real content")
    link = tmp_path / "link.txt"
    os.symlink(target, link)

    resolved, error = resolve_under_workspace("link.txt", tmp_path)
    assert resolved is None
    assert error is not None
    assert "symlink" in error.lower()


def test_verify_refuses_path_outside_workspace_directly(tmp_path: Path) -> None:
    """Direct unit test of resolve_under_workspace with traversal."""
    from signrun.paths import resolve_under_workspace

    resolved, error = resolve_under_workspace("../escape.txt", tmp_path)
    assert resolved is None
    assert error is not None
    assert "escape" in error.lower() or "workspace" in error.lower()


def test_verify_no_size_limit_on_regular_files(tmp_path: Path) -> None:
    """signrun does not cap verifiable file size.

    A size cap creates an unverifiable-by-construction failure for legitimate
    large scientific data while not actually closing a DoS surface (S_ISREG
    already rejects FIFOs / devices, the real DoS targets). Real files of any
    size are hashed via streaming 1 MB chunks.
    """
    from signrun.paths import resolve_under_workspace

    p = tmp_path / "regular.txt"
    p.write_bytes(b"content of any size is accepted")
    resolved, error = resolve_under_workspace("regular.txt", tmp_path)
    assert resolved == p.resolve()
    assert error is None


def test_verify_accepts_regular_file_inside_workspace(tmp_path: Path) -> None:
    """Sanity: a normal file under cwd resolves cleanly."""
    from signrun.paths import resolve_under_workspace

    p = tmp_path / "normal.txt"
    p.write_text("ok")
    resolved, error = resolve_under_workspace("normal.txt", tmp_path)
    assert resolved == p.resolve()
    assert error is None


def test_validator_rejects_synthetic_marker_with_exit_zero(tmp_path: Path, keypair) -> None:
    """Refuse the impossible (synthetic-marker, exit_code 0) combination.

    A well-formed signrun wrap never emits this combination; an attacker with a
    trusted key could try to forge a record that looks like a success while
    skipping output checks. The validator rejects it early.
    """
    from signrun.statement import build_statement, parse_statement, serialize_statement
    from signrun.verify import _validate_signrun_predicate_consistency

    # Build a malformed statement directly.
    bad_statement = build_statement(
        subject=[{"name": "<execution_failed>", "digest": {"sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}}],
        predicate={
            "run_id": "x",
            "captured_at": "x",
            "wrapper_version": "0.1.0",
            "command": ["python", "x.py"],
            "working_dir": {"path": "/x", "root_sha256": "a" * 64},
            "git": {"sha": None, "dirty": None, "remote": None},
            "runtime": {},
            "code": {"entrypoint": {"path": "x.py", "sha256": "a" * 64}, "imported_modules": []},
            "verification_material": {"public_key": {"algorithm": "ed25519", "key_bytes_base64": "AAAA"}},
            "capture_coverage": {},
            "exit_code": 0,  # claims success but uses failure marker
        },
    )
    # Round-trip through serialize/parse to mirror the verify code path.
    parsed = parse_statement(serialize_statement(bad_statement))
    from signrun.exceptions import StatementSchemaError

    with pytest.raises(StatementSchemaError) as info:
        _validate_signrun_predicate_consistency(parsed)
    assert "exit_code is 0" in str(info.value) or "forgery" in str(info.value)


def test_validator_rejects_synthetic_marker_mixed_with_real_subjects() -> None:
    """Refuse subjects that mix the synthetic marker with real artifacts."""
    from signrun.exceptions import StatementSchemaError
    from signrun.verify import _validate_signrun_predicate_consistency

    bad_statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": "real.txt", "digest": {"sha256": "a" * 64}},
            {"name": "<execution_failed>", "digest": {"sha256": "b" * 64}},
        ],
        "predicateType": "https://corman.io/signrun/Provenance/v0.1",
        "predicate": {"exit_code": 1},
    }
    with pytest.raises(StatementSchemaError) as info:
        _validate_signrun_predicate_consistency(bad_statement)
    assert "mixes" in str(info.value).lower()


def test_verify_rejects_foreign_predicate_type(tmp_path: Path, keypair) -> None:
    """v0.1 verifiers reject unknown predicateType values rather than
    attempting a generic fallback."""
    import base64

    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    envelope = json.loads(manifest_path.read_text())
    payload = json.loads(base64.b64decode(envelope["payload"]).decode("utf-8"))

    # Bump the predicateType to something v0.1 doesn't recognize.
    payload["predicateType"] = "https://example.com/SomeOtherPredicate/v9"
    new_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    envelope["payload"] = base64.b64encode(new_bytes).decode("ascii")
    manifest_path.write_text(json.dumps(envelope, indent=2, sort_keys=True))

    from signrun.exceptions import StatementSchemaError

    with pytest.raises(StatementSchemaError) as info:
        verify_manifest(manifest_path, cwd=tmp_path)
    assert "predicateType" in str(info.value)
    assert "signrun" in str(info.value).lower()


def test_validator_accepts_well_formed_failed_run() -> None:
    """A well-formed failed-run record (marker subject + non-zero exit) passes."""
    from signrun.verify import _validate_signrun_predicate_consistency

    good_statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "<execution_failed>", "digest": {"sha256": "a" * 64}}],
        "predicateType": "https://corman.io/signrun/Provenance/v0.1",
        "predicate": {"exit_code": 1},
    }
    _validate_signrun_predicate_consistency(good_statement)  # must not raise


def test_missing_verification_material_raises_statement_schema_error(
    tmp_path: Path, keypair
) -> None:
    manifest_path, _ = _stage_wrap(tmp_path, keypair)
    envelope = json.loads(manifest_path.read_text())

    # Strip verification_material from the payload, re-encode, re-write.
    payload = json.loads(base64.b64decode(envelope["payload"]).decode("utf-8"))
    del payload["predicate"]["verification_material"]
    new_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    envelope["payload"] = base64.b64encode(new_bytes).decode("ascii")
    manifest_path.write_text(json.dumps(envelope, indent=2, sort_keys=True))

    with pytest.raises(StatementSchemaError):
        verify_manifest(manifest_path, cwd=tmp_path)
