"""Run tests from a terminal or a scheduled task: `python -m tracer run`.

    python -m tracer status           print the ledger
    python -m tracer run              run every built-in test that may run here
    python -m tracer run T1033 ...    run the tests for these techniques

`run` exits 1 when any technique that used to be detected no longer is, so a
scheduled task can raise the alarm on a detection that quietly stopped working.
It honours the same switches as the server (TRACER_RUN, TRACER_ALLOW_IMPORTED,
TRACER_ATOMICS, TRACER_DATA_DIR).
"""
from __future__ import annotations

import argparse
import sys

from .ledger import Ledger, LedgerError, Settings
from .collect import CollectError
from .runner import RunRefused


def _print_ledger(overview: dict, out) -> None:
    for row in overview["techniques"]:
        flag = "  REGRESSED" if row["regressed"] else ""
        when = row["last_run"]["started"][:19] if row["last_run"] else "never run"
        out.write(f"{row['technique']:<11} {row['status']:<9} {when:<20} {row['name']}{flag}\n")


def main(argv: list[str] | None = None, *, ledger: Ledger | None = None, out=sys.stdout) -> int:
    parser = argparse.ArgumentParser(prog="tracer", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="print the ledger")
    run = sub.add_parser("run", help="run tests and score them")
    run.add_argument("techniques", nargs="*", help="technique ids; default is every built-in test")
    args = parser.parse_args(argv)
    ledger = ledger or Ledger(Settings.from_env())

    if args.command == "run":
        wanted = {t.upper() for t in args.techniques}
        tests, _ = ledger.tests()
        chosen = [t for t in tests.values()
                  if (t.technique in wanted if wanted else t.builtin)]
        if not chosen:
            out.write("No tests match.\n")
            return 2
        for test in sorted(chosen, key=lambda t: (t.technique, t.name)):
            reason = ledger.can_run(test)
            if reason:
                out.write(f"{test.technique:<11} skipped   {reason}\n")
                continue
            try:
                result = ledger.run(test.guid, trigger="command line")
            except (RunRefused, LedgerError, CollectError, OSError) as exc:
                out.write(f"{test.technique:<11} error     {exc}\n")
                continue
            out.write(f"{test.technique:<11} {result['verdict']:<9} {test.name}\n")
            for step in (result.get("next_steps") or {}).get("steps", []):
                out.write(f"{'':<11} to see it: {step['title']}\n")
                for command in step["commands"]:
                    out.write(f"{'':<11}   {command}\n")
        out.write("\n")

    overview = ledger.overview()
    _print_ledger(overview, out)
    return 1 if overview["regressed"] else 0
