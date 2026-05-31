"""~/.signrun/config.yaml load/save + defaults."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from signrun.config import (
    DEFAULT_EXCLUDE_GLOBS,
    Config,
    default_config,
    load_config,
    save_config,
)


def test_default_config_values() -> None:
    cfg = default_config()
    assert cfg.active_key == "default"
    assert cfg.env_capture_allowlist == []
    assert ".git/" in cfg.hash_exclude_globs
    assert ".venv/" in cfg.hash_exclude_globs


def test_default_excludes_include_known_directories() -> None:
    """Standard build-detritus directories are excluded by default."""
    for required in (".git/", "__pycache__/", "*.pyc", ".signrun/", "node_modules/"):
        assert required in DEFAULT_EXCLUDE_GLOBS


def test_config_key_paths_derive_from_signrun_dir() -> None:
    cfg = Config(signrun_dir=Path("/tmp/signrun-test"), active_key="alt")
    assert cfg.keys_dir == Path("/tmp/signrun-test/keys")
    assert cfg.runs_dir == Path("/tmp/signrun-test/runs")
    assert cfg.active_private_key_path == Path("/tmp/signrun-test/keys/alt.ed25519")
    assert cfg.active_public_key_path == Path("/tmp/signrun-test/keys/alt.ed25519.pub")


def test_load_config_missing_file_returns_defaults(tmp_path: Path) -> None:
    cfg = load_config(tmp_path / "absent.yaml")
    assert cfg.active_key == "default"


def test_save_then_load_round_trip(tmp_path: Path) -> None:
    src = Config(
        active_key="alpha",
        signrun_dir=tmp_path / "signrun-state",
        env_capture_allowlist=["SEED", "PYTHONHASHSEED"],
        hash_exclude_globs=["build/", "dist/"],
    )
    cfg_path = tmp_path / "config.yaml"
    save_config(src, cfg_path)
    loaded = load_config(cfg_path)
    assert loaded.active_key == "alpha"
    assert loaded.signrun_dir == src.signrun_dir
    assert loaded.env_capture_allowlist == ["SEED", "PYTHONHASHSEED"]
    assert loaded.hash_exclude_globs == ["build/", "dist/"]


def test_load_config_rejects_non_mapping(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("- not\n- a\n- mapping\n")
    with pytest.raises(yaml.YAMLError):
        load_config(bad)


def test_load_config_ignores_unknown_keys(tmp_path: Path) -> None:
    """Unknown keys should not break loading; defaults are used for missing fields."""
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(yaml.safe_dump({"future_field": "ignored", "active_key": "beta"}))
    cfg = load_config(cfg_path)
    assert cfg.active_key == "beta"
    # Default excludes still present.
    assert ".git/" in cfg.hash_exclude_globs


def test_load_config_filters_non_string_allowlist_entries(tmp_path: Path) -> None:
    """env_capture_allowlist values must be strings; non-strings silently dropped."""
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(yaml.safe_dump({"env_capture_allowlist": ["KEEP", 42, "KEEP2"]}))
    cfg = load_config(cfg_path)
    assert cfg.env_capture_allowlist == ["KEEP", "KEEP2"]


def test_save_config_creates_parent_directories(tmp_path: Path) -> None:
    nested = tmp_path / "a" / "b" / "c" / "config.yaml"
    save_config(Config(), nested)
    assert nested.exists()
