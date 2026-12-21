"""Test definitions, read from Atomic Red Team's YAML layout.

Tracer does not invent an attack library. A test is an Atomic Red Team test:
`<root>/<technique>/<technique>.yaml`, each file holding `atomic_tests`. The
handful shipped in `tracer/atomics` are written to be harmless and reversible;
a full Atomic Red Team checkout can be added by path and is treated as
*imported*, which the runner gates separately.

Only what can be run unattended on Windows is loaded as runnable. Everything
else is still listed, with the reason it will not run, so the ledger never
silently drops a technique.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import yaml

BUILTIN_ROOT = Path(__file__).parent / "atomics"

TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_ARGUMENT_RE = re.compile(r"#\{([A-Za-z0-9_]+)\}")
_EXECUTORS = {"powershell", "command_prompt"}

# Bounds on what is read from a file someone else wrote.
MAX_FILE_BYTES = 2_000_000
MAX_COMMAND_CHARS = 8_000


class ContentError(ValueError):
    """A test file that cannot be used."""


@dataclass(frozen=True)
class AtomicTest:
    guid: str
    technique: str
    technique_name: str
    name: str
    description: str
    executor: str
    command: str
    cleanup: str
    elevation_required: bool
    builtin: bool
    blocked: str = ""          # why it cannot be run unattended, or ""
    arguments: dict = field(default_factory=dict)

    @property
    def runnable(self) -> bool:
        return not self.blocked

    def view(self) -> dict:
        return {
            "guid": self.guid,
            "technique": self.technique,
            "technique_name": self.technique_name,
            "name": self.name,
            "description": self.description,
            "executor": self.executor,
            "command": self.command,
            "cleanup": self.cleanup,
            "elevation_required": self.elevation_required,
            "builtin": self.builtin,
            "blocked": self.blocked,
        }


def substitute(text: str, arguments: dict) -> str:
    """Fill `#{name}` placeholders with each argument's default."""
    def fill(match: re.Match) -> str:
        spec = arguments.get(match.group(1))
        if not isinstance(spec, dict) or "default" not in spec:
            raise ContentError(f"no default for argument {match.group(1)!r}")
        return str(spec["default"])
    return _ARGUMENT_RE.sub(fill, text or "")


def _stable_guid(technique: str, name: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"tracer:{technique}:{name}"))


def _one_test(technique: str, technique_name: str, raw: dict, *, builtin: bool) -> AtomicTest | None:
    if not isinstance(raw, dict):
        return None
    platforms = raw.get("supported_platforms") or []
    if "windows" not in platforms:
        return None
    name = str(raw.get("name") or "").strip()
    if not name:
        return None
    executor = raw.get("executor") if isinstance(raw.get("executor"), dict) else {}
    kind = str(executor.get("name") or "")
    arguments = raw.get("input_arguments") if isinstance(raw.get("input_arguments"), dict) else {}
    guid = str(raw.get("auto_generated_guid") or "") or _stable_guid(technique, name)

    blocked = ""
    command = cleanup = ""
    if kind not in _EXECUTORS:
        blocked = f"uses the {kind or 'unknown'} executor, which needs a person"
    elif raw.get("dependencies"):
        blocked = "needs prerequisites installed first"
    else:
        try:
            command = substitute(str(executor.get("command") or ""), arguments).strip()
            cleanup = substitute(str(executor.get("cleanup_command") or ""), arguments).strip()
        except ContentError as exc:
            blocked = str(exc)
        if not blocked and not command:
            blocked = "has no command"
        if not blocked and max(len(command), len(cleanup)) > MAX_COMMAND_CHARS:
            blocked = "command is too long"

    return AtomicTest(
        guid=guid, technique=technique, technique_name=technique_name, name=name,
        description=" ".join(str(raw.get("description") or "").split()),
        executor=kind, command=command, cleanup=cleanup,
        elevation_required=bool(executor.get("elevation_required", False)),
        builtin=builtin, blocked=blocked, arguments=arguments,
    )


def load_file(path: Path, *, builtin: bool) -> list[AtomicTest]:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ContentError(f"{path.name} is too large")
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ContentError(f"{path.name} is not valid YAML: {exc}") from None
    if not isinstance(doc, dict):
        raise ContentError(f"{path.name} is not an Atomic Red Team file")
    technique = str(doc.get("attack_technique") or "")
    if not TECHNIQUE_RE.match(technique):
        raise ContentError(f"{path.name} has no valid attack_technique")
    technique_name = str(doc.get("display_name") or technique)
    tests = doc.get("atomic_tests")
    if not isinstance(tests, list):
        raise ContentError(f"{path.name} has no atomic_tests list")
    loaded = (_one_test(technique, technique_name, raw, builtin=builtin) for raw in tests)
    return [test for test in loaded if test is not None]


def load_root(root: Path, *, builtin: bool) -> tuple[list[AtomicTest], list[str]]:
    """Every Windows test under an Atomic-layout folder, plus file problems."""
    tests: list[AtomicTest] = []
    problems: list[str] = []
    if not root.is_dir():
        return tests, [f"{root} is not a folder"]
    for folder in sorted(root.iterdir()):
        if not folder.is_dir() or not TECHNIQUE_RE.match(folder.name):
            continue
        path = folder / f"{folder.name}.yaml"
        if not path.is_file():
            continue
        try:
            tests.extend(load_file(path, builtin=builtin))
        except (ContentError, OSError) as exc:
            problems.append(str(exc))
    return tests, problems


def load_all(imported_root: Path | None = None) -> tuple[dict[str, AtomicTest], list[str]]:
    """Built-in tests, then imported ones. A built-in guid always wins."""
    tests, problems = load_root(BUILTIN_ROOT, builtin=True)
    by_guid = {test.guid: test for test in tests}
    if imported_root is not None:
        imported, more = load_root(imported_root, builtin=False)
        problems.extend(more)
        for test in imported:
            by_guid.setdefault(test.guid, test)
    return by_guid, problems
