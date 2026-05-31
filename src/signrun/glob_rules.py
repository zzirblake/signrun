"""gitignore-style glob matching for cwd snapshots and output discovery.

Used by ``wrap.py`` to filter which files in the working directory get hashed
into ``working_dir.root_sha256`` and which can appear in ``discovered_outputs``.

The matching rules are deliberately simpler than full gitignore semantics:

- Patterns ending in ``/`` match directories (and everything beneath them).
- Patterns containing ``/`` are anchored relative to the working-directory
  root.
- Patterns without ``/`` match by basename anywhere in the tree.
- ``*`` matches any non-``/`` character; ``**`` matches any path including
  ``/``.

Excludes always win over includes when both match the same path.
"""

from __future__ import annotations

import fnmatch
from collections.abc import Iterator
from pathlib import Path


def _normalize_pattern(pattern: str) -> tuple[str, bool, bool]:
    """Return ``(normalized_pattern, is_directory, is_anchored)``."""
    is_directory = pattern.endswith("/")
    if is_directory:
        pattern = pattern.rstrip("/")
    is_anchored = "/" in pattern
    return pattern, is_directory, is_anchored


def matches_pattern(rel_path: Path, pattern: str, *, is_dir: bool) -> bool:
    """Return True if ``rel_path`` (relative to the working-dir root) matches ``pattern``.

    ``is_dir`` indicates whether ``rel_path`` is a directory; directory-only
    patterns (ending in ``/``) require this to be True.
    """
    norm_pattern, dir_only, anchored = _normalize_pattern(pattern)

    if dir_only and not is_dir:
        # Also catch the case where the path is inside a matched directory.
        for parent in [rel_path, *rel_path.parents]:
            if str(parent) == ".":
                continue
            if anchored and fnmatch.fnmatchcase(str(parent), norm_pattern):
                return True
            if not anchored and fnmatch.fnmatchcase(parent.name, norm_pattern):
                return True
        return False

    rel_str = str(rel_path)
    if anchored:
        return fnmatch.fnmatchcase(rel_str, norm_pattern)

    # Unanchored patterns match by basename anywhere in the tree.
    if fnmatch.fnmatchcase(rel_path.name, norm_pattern):
        return True
    # Also try matching any path component.
    return any(fnmatch.fnmatchcase(part, norm_pattern) for part in rel_path.parts)


def is_excluded(rel_path: Path, exclude_patterns: list[str], *, is_dir: bool) -> bool:
    """Return True if any exclude pattern matches ``rel_path``."""
    return any(
        matches_pattern(rel_path, pat, is_dir=is_dir) for pat in exclude_patterns
    )


def walk_cwd(
    root: Path,
    exclude_patterns: list[str],
) -> Iterator[Path]:
    """Yield file paths under ``root`` not matched by any exclude pattern.

    Yielded paths are absolute. Directory excludes prune the walk early.
    Symlinks are followed only if their targets exist; broken symlinks are
    silently skipped (they will not appear in manifest hashes).
    """
    root = root.resolve()

    def _walk(current_dir: Path) -> Iterator[Path]:
        try:
            entries = sorted(current_dir.iterdir())
        except (OSError, PermissionError):
            return
        for entry in entries:
            try:
                rel_path = entry.relative_to(root)
            except ValueError:
                continue

            try:
                entry_is_dir = entry.is_dir()
            except OSError:
                continue

            if is_excluded(rel_path, exclude_patterns, is_dir=entry_is_dir):
                continue

            if entry_is_dir:
                yield from _walk(entry)
            elif entry.is_file():
                yield entry

    yield from _walk(root)
