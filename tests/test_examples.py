"""The example runs: always the same three outcomes, and never in the ledger."""
import json

from tracer import examples


def test_the_examples_show_each_outcome_once():
    runs = examples.runs()
    assert [r["verdict"] for r in runs] == ["detected", "missed", "blind"]
    assert all(r["example"] is True and r["trigger"] == "example" for r in runs)
    detected, missed, blind = runs
    assert detected["rules"][0]["state"] == "fired"
    assert missed["rules"] == [] and "net.exe" in missed["draft"]
    assert [s["id"] for s in blind["next_steps"]["steps"]] == ["admin", "audit_process", "sysmon_install"]
    assert detected["next_steps"] is None and detected["draft"] is None


def test_the_examples_describe_a_made_up_machine():
    text = json.dumps(examples.runs())
    assert "C:\\\\Users\\\\" not in text
    assert all(r["host"] == "LAB-WS01" and r["user"] == "LAB\\analyst" for r in examples.runs())


def test_the_examples_ignore_the_readers_own_rules(ledger):
    """Saving a rule that would catch the missed example must not change it."""
    ledger.save_rule(examples.runs()[1]["draft"])
    assert [r["verdict"] for r in examples.runs()] == ["detected", "missed", "blind"]


def test_the_examples_never_reach_the_ledger(ledger):
    before = ledger.overview()
    examples.runs()
    after = ledger.overview()
    assert before["counts"] == after["counts"]
    assert all(row["last_run"] is None for row in after["techniques"])
