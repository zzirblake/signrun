"""User-level config loaded from ``~/.signrun/config.yaml``.

The config holds machine-wide defaults: active key name, glob excludes,
environment-variable capture allowlist. Per-run overrides come from
``signrun.yaml`` next to the script (handled by ``wrap.py``) or CLI flags.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_EXCLUDE_GLOBS: tuple[str, ...] = (
    ".git/",
    "__pycache__/",
    "*.pyc",
    ".signrun/",
    "node_modules/",
    ".venv/",
    "venv/",
    "env/",
    ".pytest_cache/",
    ".ruff_cache/",
    ".mypy_cache/",
    ".tox/",
)
"""Default include/exclude convention: include everything, exclude these.

Mirrors gitignore-style conventions; intended to keep manifest size sane and
exclude irrelevant build artifacts. Override via ``hash_exclude_globs`` in
``~/.signrun/config.yaml``.
"""


@dataclass
class Config:
    """User-level signrun configuration.

    Attributes:
        active_key: Name of the active key under ``~/.signrun/keys/``. Default
            is ``"default"`` which corresponds to
            ``~/.signrun/keys/default.ed25519`` (private) and
            ``~/.signrun/keys/default.ed25519.pub`` (public).
        signrun_dir: Root directory for signrun state (default
            ``~/.signrun``).
        env_capture_allowlist: Environment variable names that may be captured
            into the manifest's ``env_keys`` field. Empty by default --
            ``signrun wrap --capture-env KEY1,KEY2`` adds keys per run.
        hash_exclude_globs: Path patterns to exclude from cwd snapshots and
            output discovery.
    """

    active_key: str = "default"
    signrun_dir: Path = field(default_factory=lambda: Path.home() / ".signrun")
    env_capture_allowlist: list[str] = field(default_factory=list)
    hash_exclude_globs: list[str] = field(
        default_factory=lambda: list(DEFAULT_EXCLUDE_GLOBS)
    )

    @property
    def keys_dir(self) -> Path:
        return self.signrun_dir / "keys"

    @property
    def runs_dir(self) -> Path:
        return self.signrun_dir / "runs"

    @property
    def active_private_key_path(self) -> Path:
        return self.keys_dir / f"{self.active_key}.ed25519"

    @property
    def active_public_key_path(self) -> Path:
        return self.keys_dir / f"{self.active_key}.ed25519.pub"

    @property
    def config_file_path(self) -> Path:
        return self.signrun_dir / "config.yaml"


def default_config() -> Config:
    """Return a Config populated entirely with v0.1 defaults."""
    return Config()


def load_config(path: Path | None = None) -> Config:
    """Load config from ``~/.signrun/config.yaml`` (or ``path`` override).

    Missing files yield ``default_config()`` rather than raising. This makes
    ``signrun init`` workable on a clean machine: the first run produces the
    config; subsequent runs reuse it.

    YAML parse errors propagate as ``yaml.YAMLError``.
    """
    if path is None:
        path = default_config().config_file_path

    if not path.exists():
        return default_config()

    raw = yaml.safe_load(path.read_text()) or {}
    if not isinstance(raw, dict):
        raise yaml.YAMLError(
            f"Config at {path} must be a YAML mapping, got {type(raw).__name__}"
        )

    config = default_config()
    if "active_key" in raw and isinstance(raw["active_key"], str):
        config.active_key = raw["active_key"]
    if "signrun_dir" in raw and isinstance(raw["signrun_dir"], str):
        config.signrun_dir = Path(raw["signrun_dir"]).expanduser()
    if "env_capture_allowlist" in raw and isinstance(raw["env_capture_allowlist"], list):
        config.env_capture_allowlist = [
            str(k) for k in raw["env_capture_allowlist"] if isinstance(k, str)
        ]
    if "hash_exclude_globs" in raw and isinstance(raw["hash_exclude_globs"], list):
        config.hash_exclude_globs = [
            str(g) for g in raw["hash_exclude_globs"] if isinstance(g, str)
        ]
    return config


def save_config(config: Config, path: Path | None = None) -> None:
    """Persist config to ``~/.signrun/config.yaml`` (or ``path`` override).

    Creates parent directories if needed. Writes as a YAML mapping with
    sorted keys for diff stability.
    """
    if path is None:
        path = config.config_file_path
    path.parent.mkdir(parents=True, exist_ok=True)

    serializable = {
        "active_key": config.active_key,
        "signrun_dir": str(config.signrun_dir),
        "env_capture_allowlist": list(config.env_capture_allowlist),
        "hash_exclude_globs": list(config.hash_exclude_globs),
    }
    path.write_text(yaml.safe_dump(serializable, sort_keys=True, default_flow_style=False))
