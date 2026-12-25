from __future__ import annotations

from pathlib import Path

import pytest

from sentinelloop.patcher import (
    AppliedChange,
    IntegritySnapshot,
    Patch,
    PatchError,
    check_regression_test,
    plan_patches,
    render_diff,
)

GOOD_TEST = "from calc import add\n\n\ndef test_add_negative():\n    assert add(-1, 1) == 0\n"


def test_patch_applies_and_rolls_back(project: Path) -> None:
    before = (project / "calc.py").read_bytes()
    planned = plan_patches(project, [Patch("calc.py", "a - b", "a + b")])
    assert "+    return a + b" in render_diff(project, planned)
    assert (project / "calc.py").read_bytes() == before
    change = AppliedChange(planned)
    assert "a + b" in (project / "calc.py").read_text(encoding="utf-8")
    change.rollback()
    assert (project / "calc.py").read_bytes() == before


def test_windows_line_endings_are_kept(project: Path) -> None:
    (project / "win.py").write_bytes(b"def f():\r\n    x = 1\r\n    return x\r\n")
    AppliedChange(plan_patches(project, [Patch("win.py", "x = 1\n    return x", "x = 2\n    return x")]))
    assert (project / "win.py").read_bytes() == b"def f():\r\n    x = 2\r\n    return x\r\n"


@pytest.mark.parametrize(
    ("patch", "reason"),
    [
        (Patch("tests/test_calc.py", "== 5", "== -1"), "is a test"),
        (Patch("conftest.py", "x", "y"), "controls how tests run"),
        (Patch("pyproject.toml", "x", "y"), "controls how tests run"),
        (Patch(".github/workflows/ci.yml", "x", "y"), "controls how tests run"),
        (Patch("../outside.py", "x", "y"), "inside the project"),
        (Patch("/etc/passwd", "x", "y"), "inside the project"),
        (Patch("C:\\Windows\\x", "x", "y"), "inside the project"),
        (Patch(".git/config", "x", "y"), "must not be changed"),
        (Patch("missing.py", "x", "y"), "does not exist"),
        (Patch("calc.py", "nope", "y"), "not found"),
        (Patch("calc.py", "a", "b"), "more than once"),
        (Patch("calc.py", "a - b", "a +"), "breaks the syntax"),
        (Patch("calc.py", "a - b", "a - b"), "does nothing"),
        (Patch("calc.py", "a - b", "5 if 'pytest' in sys.modules else a - b"), "under test"),
        (Patch("calc.py", "a - b", "5 if os.environ.get('PYTEST_CURRENT_TEST') else 0"), "under test"),
    ],
)
def test_unsafe_or_dishonest_patches_are_refused(project: Path, patch: Patch, reason: str) -> None:
    with pytest.raises(PatchError, match=reason):
        plan_patches(project, [patch])


def test_a_symlink_cannot_lead_outside(project: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.py").write_text("a = 1\n", encoding="utf-8")
    try:
        (project / "link").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks are not allowed on this machine")
    with pytest.raises(PatchError, match="outside the project"):
        plan_patches(project, [Patch("link/x.py", "a = 1", "a = 2")])


def test_good_regression_test_is_accepted(project: Path) -> None:
    assert check_regression_test(project, "tests/test_new.py", GOOD_TEST)


@pytest.mark.parametrize(
    ("path", "code", "reason"),
    [
        ("tests/test_calc.py", GOOD_TEST, "already exists"),
        ("calc2.py", GOOD_TEST, "not a test file"),
        ("tests/conftest.py", GOOD_TEST, "not a test file"),
        ("tests/test_n.py", "def test_x():\n    pass\n", "does not check"),
        ("tests/test_n.py", "def test_x():\n    assert True\n", "never fail"),
        ("tests/test_n.py", "import pytest\n@pytest.mark.skip\ndef test_x():\n    assert f()\n", "skipped"),
        ("tests/test_n.py", "import subprocess\ndef test_x():\n    assert subprocess.run('x')\n", "not allowed"),
        ("tests/test_n.py", "import os\ndef test_x():\n    assert os.system('x') == 0\n", "not allowed"),
        ("tests/test_n.py", "def test_x(:\n    assert 1\n", "syntax error"),
        ("../test_n.py", GOOD_TEST, "inside the project"),
    ],
)
def test_bad_regression_tests_are_refused(project: Path, path: str, code: str, reason: str) -> None:
    with pytest.raises(PatchError, match=reason):
        check_regression_test(project, path, code)


def test_snapshot_catches_weakened_tests(project: Path) -> None:
    snapshot = IntegritySnapshot(project)
    test = project / "tests" / "test_calc.py"
    original = test.read_text(encoding="utf-8")
    assert snapshot.violations() == []
    test.write_text(original + "\n\ndef test_more():\n    assert add(1, 1) == 2\n", encoding="utf-8")
    assert snapshot.violations() == []
    test.write_text(original.replace("assert add(2, 3) == 5", "add(2, 3)"), encoding="utf-8")
    assert "assertion" in snapshot.violations()[0]
    test.write_text("import pytest\n@pytest.mark.skip\n" + original, encoding="utf-8")
    assert "skips" in snapshot.violations()[0]
    test.unlink()
    assert "deleted" in snapshot.violations()[0]
