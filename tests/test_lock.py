"""The firewatch pin lives in two files; they must agree."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _firewatch_line(name: str) -> str:
    for line in (ROOT / name).read_text(encoding="utf-8").splitlines():
        line = line.strip().strip('",')
        if line.startswith("firewatch @ git+"):
            return line
    raise AssertionError(f"no firewatch pin in {name}")


def test_firewatch_pin_matches_pyproject():
    assert _firewatch_line("requirements.vcs.txt") == _firewatch_line("pyproject.toml")


def test_lock_file_leaves_firewatch_to_the_vcs_file():
    lock = (ROOT / "requirements.lock.txt").read_text(encoding="utf-8")
    assert "git+" not in "\n".join(l for l in lock.splitlines() if not l.startswith("#"))
