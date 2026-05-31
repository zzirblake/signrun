"""wrap() orchestrator integration tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from signrun.dsse import verify_envelope
from signrun.exceptions import (
    InputInstabilityDetected,
    InterpreterUnavailable,
    NoInputsDeclared,
    NoOutputsDeclared,
)
from signrun.sign import generate_keypair, public_key_from_base64_raw
from signrun.statement import parse_statement
from signrun.wrap import (
    WrapDeclarations,
    WrapOptions,
    expand_input_patterns,
    expand_output_patterns_post_run,
    load_declarations_from_yaml,
    probe_interpreter,
    wrap,
)


@pytest.fixture
def keypair():
    """Yield a fresh Ed25519 keypair for a single test."""
    return generate_keypair()


def _write_simple_script(cwd: Path, name: str = "simple.py") -> Path:
    """Write a script that reads ``input.txt`` and writes ``output.txt``."""
    script = cwd / name
    script.write_text(
        "from pathlib import Path\n"
        "data = Path('input.txt').read_text()\n"
        "Path('output.txt').write_text(data.upper())\n"
    )
    return script


def _setup_minimal_run(cwd: Path) -> dict[str, Path]:
    """Stage a script + declared input + declared output target in ``cwd``."""
    script = _write_simple_script(cwd)
    (cwd / "input.txt").write_text("hello\n")
    return {"script": script}


# ----- Declaration loading -----


def test_load_declarations_from_signrun_yaml(tmp_path: Path) -> None:
    yaml_path = tmp_path / "signrun.yaml"
    yaml_path.write_text("inputs:\n  - data/*.csv\noutputs:\n  - out/\n")
    decls = load_declarations_from_yaml(yaml_path)
    assert decls.inputs == ["data/*.csv"]
    assert decls.outputs == ["out/"]


def test_load_declarations_missing_file_returns_empty(tmp_path: Path) -> None:
    decls = load_declarations_from_yaml(tmp_path / "absent.yaml")
    assert decls.inputs == []
    assert decls.outputs == []


def test_expand_input_patterns_resolves_globs(tmp_path: Path) -> None:
    (tmp_path / "a.csv").write_text("")
    (tmp_path / "b.csv").write_text("")
    (tmp_path / "c.txt").write_text("")
    paths = expand_input_patterns(["*.csv"], tmp_path)
    assert [p.name for p in paths] == ["a.csv", "b.csv"]


def test_expand_input_patterns_literal_must_exist(tmp_path: Path) -> None:
    """Literal-path declarations that don't exist raise NoInputsDeclared."""
    with pytest.raises(NoInputsDeclared) as info:
        expand_input_patterns(["does_not_exist.txt"], tmp_path)
    assert "does_not_exist.txt" in str(info.value)


def test_expand_input_patterns_literal_resolves(tmp_path: Path) -> None:
    (tmp_path / "literal.txt").write_text("")
    paths = expand_input_patterns(["literal.txt"], tmp_path)
    assert [p.name for p in paths] == ["literal.txt"]


def test_expand_input_patterns_zero_match_glob_errors_by_default(tmp_path: Path) -> None:
    """Zero-match globs are silent omissions and must error by default."""
    with pytest.raises(NoInputsDeclared) as info:
        expand_input_patterns(["*.notpresent"], tmp_path)
    assert "*.notpresent" in str(info.value)
    assert "--allow-empty-globs" in str(info.value)


def test_expand_input_patterns_zero_match_glob_with_opt_in(tmp_path: Path) -> None:
    """--allow-empty-globs opt-in permits zero-match globs."""
    paths = expand_input_patterns(["*.notpresent"], tmp_path, allow_empty_globs=True)
    assert paths == []


def test_expand_input_patterns_rejects_path_outside_cwd(tmp_path: Path) -> None:
    """Capture-side path safety matches verify-side."""
    outside = tmp_path.parent / "outside.txt"
    outside.write_text("data")
    try:
        with pytest.raises(NoInputsDeclared) as info:
            expand_input_patterns(["../" + outside.name], tmp_path)
        assert "outside" in str(info.value).lower()
    finally:
        outside.unlink(missing_ok=True)


def test_expand_input_patterns_rejects_symlinks(tmp_path: Path) -> None:
    """Symlinks rejected at capture (matches verify)."""
    import os

    target = tmp_path / "target.txt"
    target.write_text("data")
    link = tmp_path / "link.txt"
    os.symlink(target, link)
    with pytest.raises(NoInputsDeclared) as info:
        expand_input_patterns(["link.txt"], tmp_path)
    assert "symlink" in str(info.value).lower()


def test_expand_input_patterns_directory_walks_recursively(tmp_path: Path) -> None:
    """Declaring a directory walks it and includes all contained files."""
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "a.csv").write_text("")
    (tmp_path / "data" / "nested").mkdir()
    (tmp_path / "data" / "nested" / "b.csv").write_text("")
    paths = expand_input_patterns(["data"], tmp_path)
    rel_names = sorted(str(p.relative_to(tmp_path)) for p in paths)
    assert rel_names == ["data/a.csv", "data/nested/b.csv"]


def test_directory_walk_raises_on_symlink(tmp_path: Path) -> None:
    """Directory walks fail loudly on symlinks rather than silently omitting
    them. A user declaring `data/` in HPC layouts must see exactly what was
    excluded, not get a hidden-omission manifest.
    """
    import os

    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "regular.csv").write_text("ok")
    external = tmp_path.parent / "external_data.h5"
    external.write_bytes(b"external")
    try:
        os.symlink(external, tmp_path / "data" / "linked.h5")
        with pytest.raises(NoInputsDeclared) as info:
            expand_input_patterns(["data"], tmp_path)
        assert "symlink" in str(info.value).lower()
        assert "linked.h5" in str(info.value)
    finally:
        external.unlink(missing_ok=True)


def test_expand_output_post_run_returns_missing_literals(tmp_path: Path) -> None:
    """Literal outputs that don't exist post-run land in missing_literals."""
    (tmp_path / "real.txt").write_text("")
    paths, empty_globs, missing = expand_output_patterns_post_run(
        ["real.txt", "absent.txt"], tmp_path
    )
    assert any(p.name == "real.txt" for p in paths)
    assert "absent.txt" in missing
    assert empty_globs == []


# ----- Interpreter probe -----


def test_probe_interpreter_accepts_signrun_venv() -> None:
    """The interpreter running this test has signrun installed."""
    import sys

    probe_interpreter(sys.executable)  # must not raise


def test_probe_interpreter_rejects_invalid_path(tmp_path: Path) -> None:
    with pytest.raises(InterpreterUnavailable):
        probe_interpreter(str(tmp_path / "nonexistent-python"))


# ----- Required-declaration enforcement -----


def test_wrap_no_inputs_default_errors(tmp_path: Path, keypair) -> None:
    """Default behavior: missing declared inputs raises NoInputsDeclared."""
    priv, pub = keypair
    paths = _setup_minimal_run(tmp_path)
    with pytest.raises(NoInputsDeclared):
        wrap(
            script_path=paths["script"],
            script_args=[],
            declarations=WrapDeclarations(inputs=[], outputs=["output.txt"]),
            options=WrapOptions(),
            private_key=priv,
            public_key=pub,
            cwd=tmp_path,
            signrun_dir=tmp_path / ".signrun",
        )


def test_wrap_no_outputs_default_errors(tmp_path: Path, keypair) -> None:
    priv, pub = keypair
    paths = _setup_minimal_run(tmp_path)
    with pytest.raises(NoOutputsDeclared):
        wrap(
            script_path=paths["script"],
            script_args=[],
            declarations=WrapDeclarations(inputs=["input.txt"], outputs=[]),
            options=WrapOptions(),
            private_key=priv,
            public_key=pub,
            cwd=tmp_path,
            signrun_dir=tmp_path / ".signrun",
        )


def test_wrap_allow_no_inputs_bypasses_input_check(tmp_path: Path, keypair) -> None:
    priv, pub = keypair
    paths = _setup_minimal_run(tmp_path)
    envelope, statement, _ = wrap(
        script_path=paths["script"],
        script_args=[],
        declarations=WrapDeclarations(inputs=[], outputs=["output.txt"]),
        options=WrapOptions(allow_no_inputs=True),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )
    pred = statement["predicate"]
    assert pred["capture_coverage"]["inputs"] == "none_declared"
    assert pred["declared_inputs"] == []


def test_wrap_allow_discovered_outputs_bypasses_output_check(tmp_path: Path, keypair) -> None:
    priv, pub = keypair
    paths = _setup_minimal_run(tmp_path)
    envelope, statement, _ = wrap(
        script_path=paths["script"],
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=[]),
        options=WrapOptions(allow_discovered_outputs=True),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )
    pred = statement["predicate"]
    assert pred["capture_coverage"]["outputs"] == "best_effort_cwd_diff"
    # output.txt should appear in discovered_outputs since the script created it.
    discovered_names = {entry["path"] for entry in pred["discovered_outputs"]}
    assert "output.txt" in discovered_names


# ----- Happy path -----


def test_wrap_happy_path_produces_verifiable_envelope(tmp_path: Path, keypair) -> None:
    priv, pub = keypair
    paths = _setup_minimal_run(tmp_path)

    envelope, statement, sidecar = wrap(
        script_path=paths["script"],
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=["output.txt"]),
        options=WrapOptions(),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )

    # Envelope verifies against the public key.
    decoded_payload = verify_envelope(envelope, pub)
    parsed_statement = parse_statement(decoded_payload)
    assert parsed_statement == statement

    # Sidecar is None (we didn't request --include-env-values).
    assert sidecar is None

    # Predicate fields are populated.
    pred = statement["predicate"]
    assert pred["wrapper_version"] == "0.1.0"
    assert pred["exit_code"] == 0
    assert pred["capture_coverage"]["input_stability"] == "stable"
    assert pred["capture_coverage"]["inputs"] == "declared"
    assert pred["capture_coverage"]["outputs"] == "declared"

    # Declared inputs + outputs recorded with hashes.
    declared_in_names = {e["path"] for e in pred["declared_inputs"]}
    declared_out_names = {e["path"] for e in pred["declared_outputs"]}
    assert "input.txt" in declared_in_names
    assert "output.txt" in declared_out_names

    # Subject = declared outputs.
    subject_names = {s["name"] for s in statement["subject"]}
    assert "output.txt" in subject_names

    # Embedded pubkey matches the keypair we passed in.
    embedded_b64 = pred["verification_material"]["public_key"]["key_bytes_base64"]
    embedded_pub = public_key_from_base64_raw(embedded_b64)
    assert verify_envelope(envelope, embedded_pub) == decoded_payload


def test_wrap_excludes_venv_from_imported_modules(tmp_path: Path, keypair) -> None:
    """.venv/ lives under cwd in conventional layouts but is NOT project code.
    imported_modules must apply the same exclude-glob rules used for cwd
    snapshots, or site-packages files leak into the manifest and reintroduce
    cross-machine instability.
    """
    priv, pub = keypair
    # Plant a fake .venv site-packages module that the script "imports."
    venv_pkg = tmp_path / ".venv" / "lib" / "python3.14" / "site-packages" / "fake_pkg"
    venv_pkg.mkdir(parents=True)
    (venv_pkg / "__init__.py").write_text("# pretend site-packages module\nX = 1\n")

    # A project-local helper that DOES belong in imported_modules.
    (tmp_path / "helper.py").write_text("VALUE = 42\n")

    script = tmp_path / "main.py"
    script.write_text(
        "import sys\n"
        # Insert the fake site-packages dir so the import resolves.
        f"sys.path.insert(0, {str(venv_pkg.parent)!r})\n"
        "import fake_pkg\n"
        "import helper\n"
        "print(helper.VALUE, fake_pkg.X)\n"
    )
    (tmp_path / "in.txt").write_text("x")
    (tmp_path / "out.txt").write_text("placeholder")

    _, statement, _ = wrap(
        script_path=script,
        script_args=[],
        declarations=WrapDeclarations(inputs=["in.txt"], outputs=["out.txt"]),
        options=WrapOptions(),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )
    module_names = {m["name"] for m in statement["predicate"]["code"]["imported_modules"]}
    # Project-local helper IS captured.
    assert "helper" in module_names
    # The .venv-resident fake_pkg is NOT captured even though its source file
    # lives under cwd, because .venv/ is in the default exclude globs.
    assert "fake_pkg" not in module_names, (
        f"fake_pkg must NOT appear in imported_modules; got {module_names}"
    )


def test_wrap_records_only_project_local_imports(tmp_path: Path, keypair) -> None:
    """imported_modules contains ONLY files under cwd; stdlib/site-packages are excluded.

    Recording absolute paths for stdlib and site-packages modules breaks
    cross-machine verification. v0.1.0 records only project-local Python files;
    runtime identity is captured via runtime.installed_packages_sha256.
    """
    priv, pub = keypair
    # A project-local helper that the entrypoint imports.
    (tmp_path / "helper.py").write_text("VALUE = 42\n")
    script = tmp_path / "main.py"
    script.write_text(
        "import json\n"  # stdlib (must NOT appear in imported_modules)
        "import pathlib\n"  # stdlib (must NOT appear)
        "import helper\n"  # project (MUST appear)
        "print(helper.VALUE)\n"
    )
    (tmp_path / "input.txt").write_text("x")
    (tmp_path / "output.txt").write_text("placeholder")

    _, statement, _ = wrap(
        script_path=script,
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=["output.txt"]),
        options=WrapOptions(),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )

    module_names = {m["name"] for m in statement["predicate"]["code"]["imported_modules"]}
    assert "helper" in module_names, (
        f"Project-local module 'helper' must appear in imported_modules; got {module_names}"
    )
    assert "json" not in module_names, "stdlib modules must NOT appear in imported_modules"
    assert "pathlib" not in module_names

    # Paths are stored relative to cwd for cross-machine portability.
    helper_entry = next(
        m for m in statement["predicate"]["code"]["imported_modules"] if m["name"] == "helper"
    )
    assert helper_entry["path"] == "helper.py"
    assert not Path(helper_entry["path"]).is_absolute()


# ----- Input stability (TOCTOU) -----


def test_wrap_detects_input_change_during_execution(tmp_path: Path, keypair) -> None:
    """A script that modifies its own declared input triggers InputInstabilityDetected."""
    priv, pub = keypair
    script = tmp_path / "modifies_input.py"
    script.write_text(
        "from pathlib import Path\n"
        # Read the input then rewrite it with different content during the run.
        "Path('input.txt').write_text('changed-mid-run')\n"
        "Path('output.txt').write_text('done')\n"
    )
    (tmp_path / "input.txt").write_text("original")

    with pytest.raises(InputInstabilityDetected) as info:
        wrap(
            script_path=script,
            script_args=[],
            declarations=WrapDeclarations(inputs=["input.txt"], outputs=["output.txt"]),
            options=WrapOptions(),
            private_key=priv,
            public_key=pub,
            cwd=tmp_path,
            signrun_dir=tmp_path / ".signrun",
        )

    assert "input.txt" in info.value.paths


def test_wrap_allow_unstable_inputs_emits_manifest_with_flag(tmp_path: Path, keypair) -> None:
    priv, pub = keypair
    script = tmp_path / "modifies_input.py"
    script.write_text(
        "from pathlib import Path\n"
        "Path('input.txt').write_text('changed')\n"
        "Path('output.txt').write_text('done')\n"
    )
    (tmp_path / "input.txt").write_text("original")

    _, statement, _ = wrap(
        script_path=script,
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=["output.txt"]),
        options=WrapOptions(allow_unstable_inputs=True),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )

    pred = statement["predicate"]
    assert pred["capture_coverage"]["input_stability"] == "unstable_run"
    assert "input.txt" in pred["unstable_artifacts"]


# ----- Exit code propagation -----


def test_wrap_records_nonzero_exit_code(tmp_path: Path, keypair) -> None:
    """When the wrapped script exits non-zero, the manifest still records the
    exit code; missing declared outputs are tolerated (the script failed)."""
    priv, pub = keypair
    script = tmp_path / "exits_nonzero.py"
    script.write_text("import sys\nsys.exit(7)\n")
    (tmp_path / "input.txt").write_text("x")
    # output.txt is declared but never produced; this is OK because the script failed.
    (tmp_path / "output.txt").write_text("placeholder")  # exists pre-existing so subject is non-empty

    _, statement, _ = wrap(
        script_path=script,
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=["output.txt"]),
        options=WrapOptions(),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )
    assert statement["predicate"]["exit_code"] == 7


def test_wrap_typo_in_literal_input_errors_pre_run(tmp_path: Path, keypair) -> None:
    """Literal-path input that doesn't exist raises NoInputsDeclared at expand time."""
    priv, pub = keypair
    script = tmp_path / "s.py"
    script.write_text("print('ok')\n")
    (tmp_path / "output.txt").write_text("placeholder")

    with pytest.raises(NoInputsDeclared) as info:
        wrap(
            script_path=script,
            script_args=[],
            declarations=WrapDeclarations(inputs=["typo_in_filename.csv"], outputs=["output.txt"]),
            options=WrapOptions(),
            private_key=priv,
            public_key=pub,
            cwd=tmp_path,
            signrun_dir=tmp_path / ".signrun",
        )
    assert "typo_in_filename.csv" in str(info.value)


def test_wrap_missing_output_after_success_errors(tmp_path: Path, keypair) -> None:
    """Script exits 0 but declared output is missing -> NoOutputsDeclared.

    Silently dropping unmatched output declarations would produce a manifest
    whose subject is a placeholder. v0.1.0 refuses instead.
    """
    priv, pub = keypair
    # Script that succeeds but never writes outt.csv (typo from outut.csv).
    script = tmp_path / "writes_correct.py"
    script.write_text("from pathlib import Path\nPath('correct.csv').write_text('data')\n")
    (tmp_path / "input.txt").write_text("x")

    with pytest.raises(NoOutputsDeclared) as info:
        wrap(
            script_path=script,
            script_args=[],
            declarations=WrapDeclarations(inputs=["input.txt"], outputs=["outt.csv"]),  # typo
            options=WrapOptions(),
            private_key=priv,
            public_key=pub,
            cwd=tmp_path,
            signrun_dir=tmp_path / ".signrun",
        )
    assert "outt.csv" in str(info.value)


def test_wrap_directory_declaration_walks_recursively(tmp_path: Path, keypair) -> None:
    """Directory in outputs declaration walks recursively and includes contained files."""
    priv, pub = keypair
    (tmp_path / "input.txt").write_text("x")
    script = tmp_path / "writes_dir.py"
    script.write_text(
        "from pathlib import Path\n"
        "Path('results').mkdir(exist_ok=True)\n"
        "Path('results/a.csv').write_text('1\\n')\n"
        "Path('results/b.csv').write_text('2\\n')\n"
    )

    _envelope, statement, _ = wrap(
        script_path=script,
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=["results"]),
        options=WrapOptions(),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )

    declared_paths = {e["path"] for e in statement["predicate"]["declared_outputs"]}
    assert "results/a.csv" in declared_paths
    assert "results/b.csv" in declared_paths
    # subject also reflects the directory walk.
    subject_names = {s["name"] for s in statement["subject"]}
    assert "results/a.csv" in subject_names
    assert "results/b.csv" in subject_names


# ----- Env handling -----


def test_wrap_captures_env_keys_only_by_default(tmp_path: Path, keypair, monkeypatch) -> None:
    priv, pub = keypair
    paths = _setup_minimal_run(tmp_path)
    monkeypatch.setenv("SEED", "42")

    _, statement, sidecar = wrap(
        script_path=paths["script"],
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=["output.txt"]),
        options=WrapOptions(capture_env_keys=["SEED"]),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )

    pred = statement["predicate"]
    assert "SEED" in pred["env_keys"]
    assert pred["env_values_sidecar"] is None
    assert sidecar is None


def test_wrap_include_env_values_writes_sidecar(tmp_path: Path, keypair, monkeypatch) -> None:
    priv, pub = keypair
    paths = _setup_minimal_run(tmp_path)
    monkeypatch.setenv("SEED", "42")

    _, statement, sidecar = wrap(
        script_path=paths["script"],
        script_args=[],
        declarations=WrapDeclarations(inputs=["input.txt"], outputs=["output.txt"]),
        options=WrapOptions(capture_env_keys=["SEED"], include_env_values=True),
        private_key=priv,
        public_key=pub,
        cwd=tmp_path,
        signrun_dir=tmp_path / ".signrun",
    )

    pred = statement["predicate"]
    assert pred["env_values_sidecar"] == "manifest.env.json"
    assert sidecar is not None
    assert sidecar.exists()
    data = json.loads(sidecar.read_text())
    assert data == {"SEED": "42"}
