"""Three recorded runs to show what the ledger looks like once it has results.

A proof ledger must never show a result that did not happen on this machine,
so these are kept apart from it: they are not stored in the database, never
appear in the ledger or its counts, and every view of them is labelled an
example. They exist so a first-time reader can see the three outcomes before
running anything.

The captures are written by hand in the shape `collect.collect` returns. The
machine, account and addresses in them are made up. They are scored against
the starter rules only, so the outcome does not change with the reader's own
rules.
"""
from __future__ import annotations

from . import draft, gaps, score
from .collect import SOURCES

HOST = "LAB-WS01"
USER = "LAB\\analyst"


def _empty(**status: str) -> dict:
    """Every log readable and empty, except the ones given another status."""
    return {source.id: {"status": status.get(source.id, "ok"), "detail": "", "seen": 0,
                        "events": [], "background": []} for source in SOURCES}


def _engine_start(host_application: str, time: str) -> dict:
    block = ("\tNewEngineState=Available\n\tPreviousEngineState=None\n\tSequenceNumber=13\n"
             "\tHostName=ConsoleHost\n\tHostVersion=5.1.26100.1\n"
             f"\tHostApplication={host_application}\n\tEngineVersion=5.1.26100.1")
    return {"NewEngineState": "Available", "PreviousEngineState": "None", "SequenceNumber": "13",
            "HostName": "ConsoleHost", "HostVersion": "5.1.26100.1",
            "HostApplication": host_application, "EngineVersion": "5.1.26100.1",
            "Data": block, "EventID": 400, "Channel": "Windows PowerShell",
            "_source": "ps_classic", "_time": time}


def _detected() -> dict:
    encoded = "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAHQAcgBhAGMAZQByACcA"
    inner = f"powershell.exe -NoProfile -EncodedCommand {encoded}"
    collected = _empty(security_process="denied", security_task="denied", sysmon_process="absent",
                       sysmon_file="absent", sysmon_registry="absent")
    collected["ps_classic"].update(seen=2, events=[
        _engine_start(f"powershell.exe -NoProfile -NonInteractive -Command {inner}", "2026-01-12T14:03:11.2140000Z"),
        _engine_start(f'"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -EncodedCommand {encoded}',
                      "2026-01-12T14:03:11.9020000Z"),
    ])
    return {
        "id": "example-detected", "technique": "T1059.001",
        "test_guid": "5d0f6a4e-8c1b-4a55-9d2e-0b7f3c1a9e04",
        "test_name": "Run an encoded PowerShell command",
        "started": "2026-01-12T14:03:10+00:00", "ended": "2026-01-12T14:03:12+00:00",
        "command_line": f"powershell.exe -NoProfile -NonInteractive -Command {inner}",
        "shows": "A rule fired. The test ran, a log recorded it, and a rule written for the technique matched.",
        "collected": collected,
    }


def _missed() -> dict:
    collected = _empty(security_process="denied", security_task="denied", sysmon_process="absent",
                       sysmon_file="absent", sysmon_registry="absent")
    collected["ps_classic"].update(seen=1, events=[
        _engine_start("powershell.exe -NoProfile -NonInteractive -Command net.exe user",
                      "2026-01-12T14:05:40.5510000Z"),
    ])
    return {
        "id": "example-missed", "technique": "T1087.001",
        "test_guid": "5d0f6a4e-8c1b-4a55-9d2e-0b7f3c1a9e03",
        "test_name": "List local accounts",
        "started": "2026-01-12T14:05:40+00:00", "ended": "2026-01-12T14:05:41+00:00",
        "command_line": "powershell.exe -NoProfile -NonInteractive -Command net.exe user",
        "shows": "The log arrived but no rule fired. This is a rule problem, and Tracer can draft the rule from what was recorded.",
        "collected": collected,
    }


def _blind() -> dict:
    return {
        "id": "example-blind", "technique": "T1016",
        "test_guid": "5d0f6a4e-8c1b-4a55-9d2e-0b7f3c1a9e02",
        "test_name": "List network settings",
        "started": "2026-01-12T14:08:02+00:00", "ended": "2026-01-12T14:08:03+00:00",
        "command_line": 'cmd.exe /d /s /c "ipconfig /all"',
        "shows": "Nothing was recorded. This is a logging problem, and no rule could have helped until it is fixed.",
        "collected": _empty(security_process="denied", security_task="denied", sysmon_process="absent",
                            sysmon_file="absent", sysmon_registry="absent"),
    }


def runs() -> list[dict]:
    """The example runs, scored now against the starter rules, in the shape
    of `Ledger.run_view` plus `example: True`, a `shows` line and, for the
    missed one, the rule Tracer would draft."""
    rules, _ = score.load_rules((score.BUILTIN_RULES, "starter"))
    out = []
    for recorded in (_detected(), _missed(), _blind()):
        collected = recorded["collected"]
        now = score.score_run(recorded["technique"], collected, rules)
        view = {
            "id": recorded["id"], "example": True, "shows": recorded["shows"],
            "host": HOST, "user": USER,
            "test_guid": recorded["test_guid"], "technique": recorded["technique"],
            "test_name": recorded["test_name"], "started": recorded["started"],
            "ended": recorded["ended"], "exit_code": 0, "timed_out": False,
            "cleanup_exit_code": None, "command_line": recorded["command_line"],
            "output": "", "trigger": "example",
            "verdict_at_run": now["verdict"], "verdict": now["verdict"], "why": now["why"],
            "rules": now["rules"], "other_fired": now["other_fired"],
            "next_steps": gaps.next_steps(now["verdict"], collected, now["rules"]),
            "sources": [{
                "id": source.id, "title": source.title, "log": source.log,
                "status": collected[source.id]["status"], "detail": "",
                "seen": collected[source.id]["seen"], "events": collected[source.id]["events"],
                "how_to_enable": source.how_to_enable,
            } for source in SOURCES],
            "draft": None,
        }
        if now["verdict"] == "missed":
            try:
                view["draft"] = draft.draft(technique=recorded["technique"],
                                            test_name=recorded["test_name"], collected=collected)
            except draft.DraftError:
                view["draft"] = None
        out.append(view)
    return out
