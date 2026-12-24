"""The ledger: what was planned, what ran, what the logs held, what fired.

Everything Tracer knows is kept here, in one SQLite file plus a folder of the
user's own rules. Two rules shape the design:

* A run's capture is kept whole, so a rule written later can be scored
  against it without running the test again.
* The ledger scores each technique's latest capture against the rules as they
  are *now*. The verdict recorded at the moment of the run is kept separately
  and is what regressions are judged by.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import collect, content, draft, gaps, runner, score

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY, test_guid TEXT NOT NULL, technique TEXT NOT NULL, test_name TEXT NOT NULL,
    started TEXT NOT NULL, ended TEXT NOT NULL, exit_code INTEGER, cleanup_exit_code INTEGER,
    command_line TEXT NOT NULL, output TEXT NOT NULL, collected TEXT NOT NULL,
    verdict TEXT NOT NULL, why TEXT NOT NULL, trigger TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS runs_by_test ON runs (test_guid, started);
CREATE TABLE IF NOT EXISTS plan (technique TEXT PRIMARY KEY, source TEXT NOT NULL, added TEXT NOT NULL);
"""
_RULE_NAME = re.compile(r"[^a-z0-9]+")
MAX_PLAN = 1_000
MAX_OWN_RULES = 500


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    run_enabled: bool = False
    allow_imported: bool = False
    atomics_dir: Path | None = None

    @classmethod
    def from_env(cls, env=os.environ, *, run_allowed_here: bool = True) -> "Settings":
        atomics = env.get("TRACER_ATOMICS", "").strip()
        return cls(
            data_dir=Path(env.get("TRACER_DATA_DIR") or "data"),
            run_enabled=env.get("TRACER_RUN") == "1" and run_allowed_here,
            allow_imported=env.get("TRACER_ALLOW_IMPORTED") == "1",
            atomics_dir=Path(atomics) if atomics else None,
        )


class LedgerError(Exception):
    """A request the ledger cannot carry out; the message is for the user."""


class Busy(LedgerError):
    """Another test is running."""


class Ledger:
    def __init__(self, settings: Settings, *, launcher=None, reader=None,
                 windows: bool | None = None, elevated: bool | None = None, settle: float = 1.0):
        self.settings = settings
        self._launcher, self._reader = launcher, reader
        self._windows, self._elevated, self._settle = windows, elevated, settle
        self._db_lock = threading.Lock()
        self._run_lock = threading.Lock()       # one test at a time: windows must not overlap
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        self.rules_dir.mkdir(exist_ok=True)
        with self._connect() as db:
            db.executescript(_SCHEMA)

    # ── storage ─────────────────────────────────────────────────
    @property
    def rules_dir(self) -> Path:
        return self.settings.data_dir / "rules"

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.settings.data_dir / "tracer.db", timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def reset(self) -> None:
        with self._db_lock, self._connect() as db:
            db.execute("DELETE FROM runs")
            db.execute("DELETE FROM plan")
        for path in self.rules_dir.glob("*.yml"):
            path.unlink()

    # ── content ─────────────────────────────────────────────────
    def tests(self) -> tuple[dict[str, content.AtomicTest], list[str]]:
        return content.load_all(self.settings.atomics_dir)

    def rules(self) -> tuple[list[score.LoadedRule], list[str]]:
        return score.load_rules((self.rules_dir, "yours"), (score.BUILTIN_RULES, "starter"))

    def can_run(self, test: content.AtomicTest) -> str:
        """'' when the test may run here, otherwise the reason it may not."""
        try:
            runner.check(test, enabled=self.settings.run_enabled,
                         allow_imported=self.settings.allow_imported,
                         windows=self._windows, elevated=self._elevated)
        except runner.RunRefused as exc:
            return str(exc)
        return ""

    # ── plan ────────────────────────────────────────────────────
    def plan(self) -> dict[str, str]:
        with self._db_lock, self._connect() as db:
            return {row["technique"]: row["source"] for row in db.execute("SELECT * FROM plan")}

    def set_plan(self, techniques: list[str], source: str) -> int:
        clean = sorted({t.upper() for t in techniques if content.TECHNIQUE_RE.match(t.upper())})
        if len(clean) > MAX_PLAN:
            raise LedgerError("That plan lists too many techniques.")
        now = datetime.now(timezone.utc).isoformat()
        with self._db_lock, self._connect() as db:
            db.execute("DELETE FROM plan")
            db.executemany("INSERT INTO plan VALUES (?, ?, ?)", [(t, source[:80], now) for t in clean])
        return len(clean)

    @staticmethod
    def techniques_in(document) -> list[str]:
        """Technique ids from an ATT&CK Navigator layer (Siege Tower exports one)
        or from a plain list of ids."""
        if isinstance(document, dict) and isinstance(document.get("techniques"), list):
            entries = document["techniques"]
            return [str(e.get("techniqueID", "")) for e in entries
                    if isinstance(e, dict) and e.get("enabled", True)]
        if isinstance(document, list):
            return [str(item) for item in document if isinstance(item, str)]
        raise LedgerError("Expected an ATT&CK Navigator layer or a list of technique ids.")

    # ── running ─────────────────────────────────────────────────
    def run(self, guid: str, *, trigger: str = "manual") -> dict:
        tests, _ = self.tests()
        test = tests.get(guid)
        if test is None:
            raise LedgerError("No such test.")
        if not self._run_lock.acquire(blocking=False):
            raise Busy("Another test is running. Wait for it to finish.")
        try:
            execution = runner.run(
                test, enabled=self.settings.run_enabled, allow_imported=self.settings.allow_imported,
                launcher=self._launcher, windows=self._windows, elevated=self._elevated,
                settle=self._settle)
            collected = collect.collect(
                execution.started, execution.ended, pid=execution.pid,
                launched=execution.command_line,
                commands=[test.command, *test.command.splitlines()],
                reader=self._reader, grace_seconds=self._settle)
        finally:
            self._run_lock.release()
        rules, _ = self.rules()
        scored = score.score_run(test.technique, collected, rules)
        run_id = uuid.uuid4().hex
        with self._db_lock, self._connect() as db:
            db.execute(
                "INSERT INTO runs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (run_id, test.guid, test.technique, test.name, execution.started.isoformat(),
                 execution.ended.isoformat(), execution.exit_code, execution.cleanup_exit_code,
                 execution.command_line, execution.output, json.dumps(collected),
                 scored["verdict"], scored["why"], trigger[:20]))
        return self.run_view(run_id)

    def _rows(self, query: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._db_lock, self._connect() as db:
            return db.execute(query, args).fetchall()

    def run_view(self, run_id: str) -> dict:
        rows = self._rows("SELECT * FROM runs WHERE id = ?", (run_id,))
        if not rows:
            raise LedgerError("No such run.")
        row = rows[0]
        collected = json.loads(row["collected"])
        rules, _ = self.rules()
        now = score.score_run(row["technique"], collected, rules)
        return {
            "id": row["id"], "test_guid": row["test_guid"], "technique": row["technique"],
            "test_name": row["test_name"], "started": row["started"], "ended": row["ended"],
            "exit_code": row["exit_code"], "timed_out": row["exit_code"] is None,
            "cleanup_exit_code": row["cleanup_exit_code"], "command_line": row["command_line"],
            "output": row["output"], "trigger": row["trigger"],
            "verdict_at_run": row["verdict"],
            "verdict": now["verdict"], "why": now["why"], "rules": now["rules"],
            "other_fired": now["other_fired"],
            "next_steps": gaps.next_steps(now["verdict"], collected, now["rules"]),
            "sources": [{
                "id": source.id, "title": source.title, "log": source.log,
                "status": collected.get(source.id, {}).get("status", "error"),
                "detail": collected.get(source.id, {}).get("detail", ""),
                "seen": collected.get(source.id, {}).get("seen", 0),
                "events": collected.get(source.id, {}).get("events", []),
                "how_to_enable": source.how_to_enable,
            } for source in collect.SOURCES],
        }

    def _collected(self, run_id: str) -> tuple[sqlite3.Row, dict]:
        rows = self._rows("SELECT * FROM runs WHERE id = ?", (run_id,))
        if not rows:
            raise LedgerError("No such run.")
        return rows[0], json.loads(rows[0]["collected"])

    # ── rules ───────────────────────────────────────────────────
    def draft_rule(self, run_id: str) -> dict:
        row, collected = self._collected(run_id)
        try:
            text = draft.draft(technique=row["technique"], test_name=row["test_name"], collected=collected)
        except draft.DraftError as exc:
            raise LedgerError(str(exc)) from None
        return {"rule": text, "check": self.check_rule(run_id, text)}

    def check_rule(self, run_id: str, text: str) -> dict:
        """Score rule text against a stored capture, without saving it."""
        row, collected = self._collected(run_id)
        rule = score.parse(text)             # SigmaError reaches the caller
        result = score.score_rule(score.LoadedRule(rule, text, "yours", "unsaved"), collected)
        return {
            "state": result["state"], "matched": result["matched"],
            "background_matches": result["background_matches"],
            "covers_technique": row["technique"] in rule.techniques,
            "sources": result["sources"],
        }

    def save_rule(self, text: str) -> dict:
        rule = score.parse(text)
        if len(list(self.rules_dir.glob("*.yml"))) >= MAX_OWN_RULES:
            raise LedgerError("The rules folder is full.")
        stem = _RULE_NAME.sub("-", (rule.title or "rule").lower()).strip("-")[:60] or "rule"
        path = self.rules_dir / f"{stem}.yml"
        if path.exists():
            path = self.rules_dir / f"{stem}-{uuid.uuid4().hex[:6]}.yml"
        path.write_text(text, encoding="utf-8", newline="\n")
        return {"filename": path.name, "title": rule.title, "techniques": list(rule.techniques)}

    # ── the ledger itself ───────────────────────────────────────
    def overview(self) -> dict:
        tests, test_problems = self.tests()
        rules, rule_problems = self.rules()
        plan = self.plan()
        latest: dict[str, sqlite3.Row] = {}
        history: dict[str, list[str]] = {}
        for row in self._rows("SELECT * FROM runs ORDER BY started"):
            latest[row["technique"]] = row
            history.setdefault(row["test_guid"], []).append(row["verdict"])

        names = {test.technique: test.technique_name for test in tests.values()}
        techniques = set(names) | set(plan) | {t for r in rules for t in r.rule.techniques}
        rows = []
        for technique in sorted(techniques):
            mine = sorted((t for t in tests.values() if t.technique == technique),
                          key=lambda t: (not t.builtin, t.name))
            rule_count = sum(1 for r in rules if technique in r.rule.techniques)
            row = latest.get(technique)
            entry = {
                "technique": technique, "name": names.get(technique, ""),
                "planned": technique in plan, "rule_count": rule_count,
                "tests": [{**t.view(), "refused": self.can_run(t)} for t in mine],
                "last_run": None, "status": "untested" if mine else "no_test", "regressed": False,
            }
            if row is not None:
                now = score.score_run(technique, json.loads(row["collected"]), rules)
                past = history.get(row["test_guid"], [])
                entry.update(
                    status=now["verdict"],
                    regressed=row["verdict"] != "detected" and "detected" in past[:-1],
                    last_run={"id": row["id"], "started": row["started"], "test_name": row["test_name"],
                              "events": now["events"], "why": now["why"],
                              "verdict_at_run": row["verdict"]})
            rows.append(entry)
        counts: dict[str, int] = {}
        for entry in rows:
            counts[entry["status"]] = counts.get(entry["status"], 0) + 1
        return {
            "techniques": rows, "counts": counts,
            "regressed": sum(1 for entry in rows if entry["regressed"]),
            "problems": test_problems + rule_problems,
            "run_enabled": self.settings.run_enabled,
            "allow_imported": self.settings.allow_imported,
            "imported_from": str(self.settings.atomics_dir) if self.settings.atomics_dir else "",
        }

    def runs_for(self, technique: str, limit: int = 20) -> list[dict]:
        rows = self._rows("SELECT id, test_name, started, verdict, trigger FROM runs "
                          "WHERE technique = ? ORDER BY started DESC LIMIT ?", (technique, limit))
        return [dict(row) for row in rows]
