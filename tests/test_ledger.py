import io
import threading

import pytest

from tracer import cli
from tracer.ledger import Busy, Ledger, LedgerError, Settings
from conftest import guid_for

WHOAMI = "powershell.exe -NoProfile -NonInteractive -Command whoami"


def row(ledger, technique):
    return next(r for r in ledger.overview()["techniques"] if r["technique"] == technique)


def test_a_fresh_ledger_lists_every_technique_as_not_run(ledger):
    overview = ledger.overview()
    assert overview["counts"] == {"untested": 18} and overview["regressed"] == 0
    assert overview["run_enabled"] and all(not r["planned"] and r["last_run"] is None for r in overview["techniques"])


def test_a_run_that_a_rule_catches_is_recorded_as_detected(ledger, windows):
    windows.logs = {"ps_classic": {"status": "ok", "events": [windows.ps_start(WHOAMI)]}}
    run = ledger.run(guid_for(ledger, "T1033"))
    assert run["verdict"] == "detected" and run["verdict_at_run"] == "detected"
    assert windows.started[0][-1] == "whoami"
    assert [s["status"] for s in run["sources"]] == ["ok"] * 7
    assert row(ledger, "T1033")["status"] == "detected"
    assert ledger.runs_for("T1033")[0]["id"] == run["id"]


def test_a_run_with_no_telemetry_is_blind_and_cannot_be_drafted_from(ledger, windows):
    windows.logs = {"sysmon_process": {"status": "absent"}, "security_process": {"status": "denied"}}
    run = ledger.run(guid_for(ledger, "T1016"))
    assert run["verdict"] == "blind"
    assert {s["id"]: s["status"] for s in run["sources"]}["security_process"] == "denied"
    with pytest.raises(LedgerError, match="Turn on a log source"):
        ledger.draft_rule(run["id"])
    # ...and the run says what to change, starting with the cheapest thing.
    steps = run["next_steps"]["steps"]
    assert steps[0]["id"] == "admin" and steps[-1]["id"] == "sysmon_install"
    out = io.StringIO()
    cli.main(["run", "T1016"], ledger=ledger, out=out)
    assert "to see it: Start Tracer from an administrator terminal" in out.getvalue()
    assert "auditpol /set" in out.getvalue()


def test_missed_then_draft_check_save_turns_the_technique_detected_without_a_rerun(ledger, windows):
    windows.logs = {"ps_classic": {"status": "ok", "events": [
        windows.ps_start("powershell.exe -NoProfile -NonInteractive -Command net.exe user")]}}
    run = ledger.run(guid_for(ledger, "T1087.001"))
    assert run["verdict"] == "missed" and "no rule" in run["why"]

    drafted = ledger.draft_rule(run["id"])
    assert drafted["check"] == {"state": "fired", "matched": 1, "background_matches": 0,
                                "covers_technique": True, "sources": ["ps_classic"]}
    starts = len(windows.started)
    saved = ledger.save_rule(drafted["rule"])
    assert saved["techniques"] == ["T1087.001"] and (ledger.rules_dir / saved["filename"]).is_file()

    assert len(windows.started) == starts                    # scored from the stored capture
    after = ledger.run_view(run["id"])
    assert after["verdict"] == "detected" and after["verdict_at_run"] == "missed"
    assert row(ledger, "T1087.001")["status"] == "detected"


def test_checking_a_rule_reports_noise_and_a_missing_technique_tag(ledger, windows):
    windows.logs = {"ps_classic": {"status": "ok", "events": [
        windows.ps_start(WHOAMI), windows.ps_start("powershell.exe -File C:\\corp\\whoami-report.ps1")]}}
    run = ledger.run(guid_for(ledger, "T1033"))
    loose = ("title: loose\ntags: [attack.t1082]\nlogsource: {product: windows, category: ps_classic_start}\n"
             "detection:\n  selection:\n    Data|contains: 'whoami'\n  condition: selection\n")
    check = ledger.check_rule(run["id"], loose)
    assert check["state"] == "fired" and check["background_matches"] == 1 and not check["covers_technique"]


def test_a_detection_that_stops_working_is_flagged_as_regressed(ledger, windows):
    guid = guid_for(ledger, "T1033")
    windows.logs = {"ps_classic": {"status": "ok", "events": [windows.ps_start(WHOAMI)]}}
    ledger.run(guid)
    assert not row(ledger, "T1033")["regressed"]
    windows.logs = {}                                         # the log source went quiet
    ledger.run(guid)
    entry = row(ledger, "T1033")
    assert entry["status"] == "blind" and entry["regressed"]
    assert ledger.overview()["regressed"] == 1


def test_a_technique_that_was_never_detected_is_not_a_regression(ledger, windows):
    guid = guid_for(ledger, "T1016")
    ledger.run(guid)
    ledger.run(guid)
    assert not row(ledger, "T1016")["regressed"]


def test_only_one_test_runs_at_a_time(ledger, windows):
    entered, release = threading.Event(), threading.Event()

    def slow(argv, timeout):
        entered.set()
        release.wait(5)
        return 1, 0, ""
    ledger._launcher = slow
    worker = threading.Thread(target=ledger.run, args=(guid_for(ledger, "T1033"),))
    worker.start()
    assert entered.wait(5)
    with pytest.raises(Busy):
        ledger.run(guid_for(ledger, "T1016"))
    release.set()
    worker.join(5)
    ledger.run(guid_for(ledger, "T1016"))                     # the lock was released


def test_the_lock_is_released_when_reading_the_logs_fails(ledger, windows):
    from tracer.collect import CollectError
    ledger._reader = lambda script, timeout: "rubbish"
    with pytest.raises(CollectError):
        ledger.run(guid_for(ledger, "T1033"))
    ledger._reader = windows.reader
    assert ledger.run(guid_for(ledger, "T1033"))["id"]


def test_a_navigator_layer_marks_techniques_as_planned_and_adds_ones_with_no_test(ledger):
    layer = {"name": "x", "techniques": [
        {"techniqueID": "T1033"}, {"techniqueID": "t1486", "enabled": True},
        {"techniqueID": "T1110", "enabled": False}, {"techniqueID": "<script>"}, "junk"]}
    assert ledger.set_plan(Ledger.techniques_in(layer), "layer.json") == 2
    assert row(ledger, "T1033")["planned"]
    extra = row(ledger, "T1486")
    assert extra["planned"] and extra["status"] == "no_test" and extra["tests"] == []
    assert ledger.set_plan(["T1016"], "list") == 1 and not row(ledger, "T1033")["planned"]
    with pytest.raises(LedgerError):
        Ledger.techniques_in({"not": "a layer"})


def test_with_running_switched_off_every_test_says_why_and_nothing_starts(tmp_path, windows):
    ledger = Ledger(Settings(data_dir=tmp_path), launcher=windows.launcher, reader=windows.reader, windows=True)
    assert all("TRACER_RUN" in t["refused"] for r in ledger.overview()["techniques"] for t in r["tests"])
    from tracer.runner import RunRefused
    with pytest.raises(RunRefused):
        ledger.run(guid_for(ledger, "T1033"))
    assert windows.started == [] and windows.scripts == []


def test_the_run_switch_is_ignored_where_running_is_not_allowed():
    env = {"TRACER_RUN": "1", "TRACER_ALLOW_IMPORTED": "1", "TRACER_DATA_DIR": "d", "TRACER_ATOMICS": " C:/a "}
    assert Settings.from_env(env).run_enabled
    off = Settings.from_env(env, run_allowed_here=False)
    assert not off.run_enabled and off.allow_imported and str(off.atomics_dir).replace("\\", "/") == "C:/a"
    assert not Settings.from_env({}).run_enabled and Settings.from_env({}).atomics_dir is None


def test_saved_rules_get_safe_file_names_inside_the_rules_folder(ledger):
    text = ("title: '../../evil\\name: x'\ntags: [attack.t1033]\nlogsource: {product: windows}\n"
            "detection:\n  selection:\n    Data|contains: 'a'\n  condition: selection\n")
    first, second = ledger.save_rule(text), ledger.save_rule(text)
    assert first["filename"] == "evil-name-x.yml" and second["filename"] != first["filename"]
    assert {p.parent for p in ledger.rules_dir.glob("*.yml")} == {ledger.rules_dir}


def test_the_command_line_runs_the_shipped_tests_and_fails_on_a_regression(ledger, windows):
    out = io.StringIO()
    windows.logs = {"ps_classic": {"status": "ok", "events": [windows.ps_start(WHOAMI)]}}
    assert cli.main(["run", "T1033"], ledger=ledger, out=out) == 0
    assert "T1033       detected" in out.getvalue()
    windows.logs = {}
    out = io.StringIO()
    assert cli.main(["run"], ledger=ledger, out=out) == 1
    assert "REGRESSED" in out.getvalue() and len(ledger.runs_for("T1016")) == 1
    assert cli.main(["run", "T9999"], ledger=ledger, out=io.StringIO()) == 2
    assert cli.main(["status"], ledger=ledger, out=io.StringIO()) == 1
