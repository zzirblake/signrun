"""Workspace path-safety, shared between capture and verification.

Both ``wrap`` (capture) and ``verify`` refuse to hash paths that escape the
workspace, symlinks, and non-regular files. Sharing one resolver guarantees a
signrun-produced manifest verifies cleanly on the filesystem that produced it.
"""

from __future__ import annotations

import os
import stat as stat_module
from pathlib import Path


def resolve_under_workspace(
    candidate: str | Path, workspace: Path
) -> tuple[Path | None, str | None]:
    """Resolve ``candidate`` under ``workspace`` and enforce safety constraints.

    Returns ``(resolved, error)``. ``error`` is None when the path is safe to
    use; otherwise it names why the path was rejected. A non-existent path is
    NOT an error: it returns ``(resolved, None)`` so callers can distinguish
    "unsafe" from "absent" -- verify records absence as drift, while capture
    rejects it as a hard error.

    Constraints, in order:
        * resolution must not raise (bad path components);
        * the resolved path must stay under ``workspace`` (no traversal escape);
        * an existing path must not be a symlink (the link encodes information
          that can change without the target changing);
        * an existing path must be a regular file (no FIFOs, devices, sockets).

    A downloaded manifest could name attacker-selected local paths
    (``/etc/shadow``, ``/dev/urandom``, named pipes); the verifier must NOT hash
    arbitrary local paths just because a signature verified.
    """
    workspace_resolved = workspace.resolve()
    candidate_path = Path(candidate)
    if not candidate_path.is_absolute():
        candidate_path = workspace / candidate_path
    try:
        resolved = candidate_path.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        return None, f"path resolution failed: {exc}"

    try:
        resolved.relative_to(workspace_resolved)
    except ValueError:
        return None, (
            f"path escapes workspace root {str(workspace_resolved)!r}; signrun "
            f"refuses to hash files outside the workspace"
        )

    if not resolved.exists():
        return resolved, None

    if candidate_path.is_symlink() or os.path.islink(candidate_path):
        return None, "path is a symlink; signrun refuses symlinks"

    try:
        st = resolved.lstat()
    except OSError as exc:
        return None, f"stat failed: {exc}"

    if not stat_module.S_ISREG(st.st_mode):
        return None, (
            f"path is not a regular file (mode {oct(st.st_mode)}); "
            f"signrun refuses FIFOs, devices, sockets, and similar"
        )

    return resolved, None


def relativize(path: Path, base: Path) -> str:
    """Return ``path`` relative to ``base`` as a string, falling back to the
    resolved absolute path when ``path`` is not under ``base``."""
    resolved = path.resolve()
    try:
        return str(resolved.relative_to(base.resolve()))
    except ValueError:
        return str(resolved)
