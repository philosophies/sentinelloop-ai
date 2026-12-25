"""Apply small, exact code edits, refuse cheating, and write regression tests."""

from __future__ import annotations

import ast
import difflib
import fnmatch
import hashlib
import os
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from sentinelloop.models import atomic_write


class PatchError(ValueError):
    """The proposed change is unsafe, out of bounds, or does not apply."""


_SKIP_FOLDERS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".sentinelloop",
    "dist",
    "build",
    ".tox",
}
_TEST_FILE = re.compile(
    r"(^|/)(test_[^/]+\.py|[^/]+_test\.(py|go)|[^/]+\.(test|spec)\.[cm]?[jt]sx?|[^/]+(Test|Tests|Spec)\.(java|kt|cs))$"
)
_TEST_FOLDER = re.compile(r"(^|/)(tests?|__tests__|spec)/")
_TEST_SETTINGS = re.compile(
    r"(^|/)(conftest\.py|pytest\.ini|tox\.ini|setup\.cfg|noxfile\.py|\.coveragerc|pyproject\.toml|package\.json"
    r"|(jest|vitest|playwright|karma)\.config\.\w+|Makefile)$|(^|/)\.(github|gitlab|circleci)(/|-ci)"
)
_SKIP_MARK = re.compile(
    r"pytest\.(mark\.)?(skip|skipif|xfail|importorskip)\b|unittest\.(skip|expectedFailure)|@skip"
    r"|\b(it|test|describe)\.(skip|todo|only)\b|\bxit\(|\bxdescribe\(|\bt\.Skip"
)
_CHEATS = re.compile(
    r"PYTEST_CURRENT_TEST|['\"]pytest['\"]\s+in\s+sys\.modules|JEST_WORKER_ID|process\.env\.NODE_ENV\s*===?\s*['\"]test"
)
_ASSERTION = re.compile(r"\bassert\b|\bassert\w+\(|\bexpect\(|pytest\.raises|\brequire\.\w+\(|\bt\.(Error|Fatal)f?\(")
_TEST_CASE = re.compile(r"(?m)^\s*(async )?def test_|\b(it|test)\(|^func Test|@Test\b")
_UNSAFE_IMPORTS = {
    "subprocess",
    "socket",
    "shutil",
    "ctypes",
    "requests",
    "httpx",
    "urllib",
    "http",
    "ftplib",
    "smtplib",
}
_UNSAFE_CALLS = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "system",
    "popen",
    "remove",
    "unlink",
    "rmtree",
    "rmdir",
}


@dataclass(frozen=True)
class Patch:
    """Replace one exact, unique piece of text in one file."""

    path: str
    search: str
    replace: str


def is_test_file(path: str) -> bool:
    return bool(_TEST_FILE.search(path) or _TEST_FOLDER.search(path))


def resolve_inside(root: Path, relative: str) -> Path:
    """Resolve a path from the model, refusing anything outside the project."""
    text = relative.replace("\\", "/")
    pure = PurePosixPath(text)
    if not text or pure.is_absolute() or ":" in text or ".." in pure.parts:
        raise PatchError(f"Not a path inside the project: {relative!r}")
    if _SKIP_FOLDERS & set(pure.parts):
        raise PatchError(f"{relative} is in a folder that must not be changed")
    root = root.resolve()
    path = (root / Path(*pure.parts)).resolve()
    if root not in path.parents:
        raise PatchError(f"{relative} points outside the project")
    return path


def _locate(content: str, search: str) -> tuple[int, int]:
    count = content.count(search)
    if count == 1:
        start = content.index(search)
        return start, start + len(search)
    if count > 1:
        raise PatchError("The text to replace appears more than once")
    raise PatchError("The text to replace was not found")


def plan_patches(root: Path, patches: Sequence[Patch]) -> dict[Path, str]:
    """Return new file contents without touching the disk. Raises PatchError on any problem."""
    if not patches:
        raise PatchError("There is no change to apply")
    root = root.resolve()
    planned: dict[Path, str] = {}
    for patch in patches:
        path = resolve_inside(root, patch.path)
        relative = path.relative_to(root).as_posix()
        if is_test_file(relative):
            raise PatchError(f"{relative} is a test. Existing tests may not be changed to make a check pass")
        if _TEST_SETTINGS.search(relative):
            raise PatchError(f"{relative} controls how tests run and may not be changed")
        if not path.is_file():
            raise PatchError(f"{relative} does not exist")
        if not patch.search.strip():
            raise PatchError("The text to replace is empty")
        if _CHEATS.search(patch.replace):
            raise PatchError("The change behaves differently under test")
        content = planned.get(path)
        if content is None:
            with path.open(encoding="utf-8", newline="") as stream:
                content = stream.read()
        search, replace = patch.search, patch.replace
        if "\r\n" in content and "\r\n" not in search:
            search, replace = (
                search.replace("\n", "\r\n"),
                replace.replace("\r\n", "\n").replace("\n", "\r\n"),
            )
        start, end = _locate(content, search)
        updated = content[:start] + replace + content[end:]
        if updated == content:
            raise PatchError("The change does nothing")
        if path.suffix == ".py":
            try:
                ast.parse(updated)
            except SyntaxError as exc:
                raise PatchError(f"The change breaks the syntax of {relative}: {exc.msg} (line {exc.lineno})") from exc
        planned[path] = updated
    return planned


def render_diff(root: Path, planned: dict[Path, str]) -> str:
    """Show planned changes as a unified diff for the person who approves them."""
    root = root.resolve()
    parts: list[str] = []
    for path, updated in planned.items():
        name = path.relative_to(root).as_posix()
        before = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
        after = updated.replace("\r\n", "\n").splitlines()
        parts.extend(difflib.unified_diff(before, after, f"a/{name}", f"b/{name}", lineterm=""))
    return "\n".join(parts)


class AppliedChange:
    """Files written to disk, with everything needed to put them back."""

    def __init__(self, planned: dict[Path, str]) -> None:
        self.files = list(planned)
        self._before = {path: path.read_bytes() if path.exists() else None for path in planned}
        try:
            for path, content in planned.items():
                atomic_write(path, content)
        except OSError:
            self.rollback()
            raise

    def rollback(self) -> None:
        for path, content in self._before.items():
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(content)


def check_regression_test(root: Path, path: str, code: str) -> dict[Path, str]:
    """Validate a new test file from the model and return it as a planned change."""
    target = resolve_inside(root, path)
    relative = target.relative_to(root.resolve()).as_posix()
    if not is_test_file(relative) or target.name == "conftest.py":
        raise PatchError(f"{relative} is not a test file name")
    if target.exists():
        raise PatchError(f"{relative} already exists and may not be replaced")
    if _SKIP_MARK.search(code):
        raise PatchError("The new test is skipped")
    if not _TEST_CASE.search(code) or not _ASSERTION.search(code):
        raise PatchError("The new test does not check anything")
    if target.suffix == ".py":
        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            raise PatchError(f"The new test has a syntax error: {exc.msg}") from exc
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [(node.module or "").split(".")[0]]
            if unsafe := _UNSAFE_IMPORTS & set(names):
                raise PatchError(f"The new test imports {sorted(unsafe)[0]}, which is not allowed")
            if isinstance(node, ast.Call):
                function = node.func
                called = function.id if isinstance(function, ast.Name) else getattr(function, "attr", "")
                if called in _UNSAFE_CALLS and not (
                    called == "remove" and isinstance(function, ast.Attribute) and not _is_os_module(function.value)
                ):
                    raise PatchError(f"The new test calls {called}(), which is not allowed")
            if isinstance(node, ast.Assert) and isinstance(node.test, ast.Constant) and node.test.value:
                raise PatchError("The new test has an assertion that can never fail")
    return {target: code if code.endswith("\n") else code + "\n"}


def _is_os_module(node: ast.expr) -> bool:
    return isinstance(node, ast.Name) and node.id in {"os", "pathlib"}


def iter_project_files(root: Path, pattern: str = "*") -> Iterable[Path]:
    """Walk project files, leaving out dependencies and build output."""
    for folder, folders, files in os.walk(root):
        folders[:] = sorted(set(folders) - _SKIP_FOLDERS)
        for name in sorted(fnmatch.filter(files, pattern)):
            yield Path(folder) / name


class IntegritySnapshot:
    """Proves that no test was deleted, skipped, or weakened during a run."""

    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._before = self._scan()

    def _scan(self) -> dict[str, tuple[str, int, int, int]]:
        state: dict[str, tuple[str, int, int, int]] = {}
        for path in iter_project_files(self._root):
            relative = path.relative_to(self._root).as_posix()
            if not (is_test_file(relative) or _TEST_SETTINGS.search(relative)):
                continue
            data = path.read_bytes()
            text = data.decode("utf-8", "replace")
            state[relative] = (
                hashlib.sha256(data).hexdigest(),
                len(_TEST_CASE.findall(text)),
                len(_ASSERTION.findall(text)),
                len(_SKIP_MARK.findall(text)),
            )
        return state

    def violations(self) -> list[str]:
        """List every test that disappeared or got weaker since the snapshot."""
        now = self._scan()
        problems: list[str] = []
        for name, (digest, cases, assertions, skips) in self._before.items():
            if name not in now:
                problems.append(f"{name} was deleted")
                continue
            new_digest, new_cases, new_assertions, new_skips = now[name]
            if new_digest == digest:
                continue
            if new_cases < cases:
                problems.append(f"{name} lost {cases - new_cases} test(s)")
            if new_assertions < assertions:
                problems.append(f"{name} lost {assertions - new_assertions} assertion(s)")
            if new_skips > skips:
                problems.append(f"{name} now skips more tests")
        return problems

    def accept_new(self) -> None:
        """Include tests written during the run, so that later steps cannot weaken them either."""
        for name, value in self._scan().items():
            self._before.setdefault(name, value)
