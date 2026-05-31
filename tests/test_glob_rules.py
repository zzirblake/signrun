"""Glob exclude matching + cwd walking."""

from __future__ import annotations

from pathlib import Path

from signrun.glob_rules import is_excluded, matches_pattern, walk_cwd


def test_basename_pattern_unanchored() -> None:
    """Patterns without slashes match by basename anywhere in the tree."""
    assert matches_pattern(Path("foo.pyc"), "*.pyc", is_dir=False) is True
    assert matches_pattern(Path("a/b/foo.pyc"), "*.pyc", is_dir=False) is True
    assert matches_pattern(Path("foo.py"), "*.pyc", is_dir=False) is False


def test_directory_pattern_excludes_contents() -> None:
    """A trailing-slash pattern matches the directory AND everything below."""
    assert matches_pattern(Path("__pycache__"), "__pycache__/", is_dir=True) is True
    assert matches_pattern(
        Path("a/__pycache__/x.pyc"), "__pycache__/", is_dir=False
    ) is True
    assert matches_pattern(Path("a/foo.py"), "__pycache__/", is_dir=False) is False


def test_anchored_pattern_matches_full_path() -> None:
    """A pattern containing ``/`` is matched against the full relative path."""
    assert matches_pattern(Path("build/output.txt"), "build/output.txt", is_dir=False) is True
    assert matches_pattern(Path("a/build/output.txt"), "build/output.txt", is_dir=False) is False


def test_is_excluded_with_multiple_patterns() -> None:
    patterns = [".git/", "*.pyc", "node_modules/"]
    assert is_excluded(Path(".git/HEAD"), patterns, is_dir=False) is True
    assert is_excluded(Path("dist/lib.pyc"), patterns, is_dir=False) is True
    assert is_excluded(Path("node_modules/foo/index.js"), patterns, is_dir=False) is True
    assert is_excluded(Path("src/main.py"), patterns, is_dir=False) is False


def test_walk_cwd_excludes_directories(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.py").write_text("print('hi')\n")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text("ref: main\n")
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "x.pyc").write_text("")

    results = sorted(walk_cwd(tmp_path, [".git/", "__pycache__/"]))
    # Only src/main.py should remain.
    rel_results = [p.relative_to(tmp_path) for p in results]
    assert rel_results == [Path("src/main.py")]


def test_walk_cwd_excludes_by_extension(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("")
    (tmp_path / "b.pyc").write_text("")
    (tmp_path / "c.pyc").write_text("")

    results = sorted(walk_cwd(tmp_path, ["*.pyc"]))
    rel_results = [p.relative_to(tmp_path).name for p in results]
    assert rel_results == ["a.py"]


def test_walk_cwd_handles_nested_excluded_dirs(tmp_path: Path) -> None:
    deep = tmp_path / "src" / "submodule" / ".venv" / "lib" / "x.py"
    deep.parent.mkdir(parents=True)
    deep.write_text("")
    (tmp_path / "src" / "main.py").write_text("")

    results = sorted(walk_cwd(tmp_path, [".venv/"]))
    rel_results = [str(p.relative_to(tmp_path)) for p in results]
    assert rel_results == ["src/main.py"]


def test_walk_cwd_empty_root_returns_empty(tmp_path: Path) -> None:
    assert list(walk_cwd(tmp_path, [])) == []
