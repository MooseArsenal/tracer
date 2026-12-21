import json
from datetime import datetime, timezone

import pytest

from tracer import collect

START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def run_collect(windows, **kwargs):
    defaults = dict(pid=4242, launched='powershell.exe -NoProfile -NonInteractive -Command "whoami /user"',
                    commands=["whoami /user"], reader=windows.reader, grace_seconds=0)
    return collect.collect(START, START, **{**defaults, **kwargs})


def test_the_reader_script_carries_only_timestamps_and_the_fixed_source_list():
    script = collect.build_script(START, START)
    assert "2026-01-01T00:00:00.0000000Z" in script
    assert "__" not in script
    for source in collect.SOURCES:
        assert source.log in script
    # It reads logs and prints JSON. It must never write, delete or fetch.
    for verb in ("Remove-", "Set-", "Clear-EventLog", "Invoke-WebRequest", "Invoke-Expression", "Start-Process"):
        assert verb not in script


def test_the_reader_asks_for_the_log_itself_before_filtering_and_uses_local_time():
    script = collect.build_script(START, START)
    assert script.index("-LogName $s.log -MaxEvents 1") < script.index("-FilterHashtable")
    assert script.count(".ToLocalTime()") == 2


def test_each_source_reports_its_own_status(windows):
    windows.logs = {"sysmon_process": {"status": "absent"}, "security_process": {"status": "denied"},
                    "ps_script": {"status": "error", "detail": "boom"}, "sysmon_file": {"status": "weird"}}
    out = run_collect(windows)
    assert out["sysmon_process"]["status"] == "absent"
    assert out["security_process"]["status"] == "denied"
    assert out["ps_script"]["status"] == "error" and out["ps_script"]["detail"] == "boom"
    assert out["sysmon_file"]["status"] == "error"          # an unknown status is never "ok"
    assert out["ps_classic"] == {"status": "ok", "detail": "", "seen": 0, "events": [], "background": []}


def test_a_powershell_start_is_tied_to_the_test_by_its_command_line(windows):
    windows.logs = {"ps_classic": {"status": "ok", "events": [
        windows.ps_start("powershell.exe -NoProfile -NonInteractive -Command whoami /user"),
        windows.ps_start("powershell.exe -File C:\\corp\\whoami /user report.ps1"),
    ]}}
    out = run_collect(windows)["ps_classic"]
    assert out["seen"] == 2 and len(out["events"]) == 1 and len(out["background"]) == 1
    event = out["events"][0]
    assert event["EventID"] == 400 and event["Channel"] == "Windows PowerShell"
    assert event["HostApplication"].endswith("whoami /user") and "HostApplication=" in event["Data"]
    assert out["background"][0]["HostApplication"].endswith("report.ps1")   # mentions it; not ours


def test_child_and_grandchild_processes_belong_to_the_test_and_strangers_do_not(windows):
    windows.logs = {"sysmon_process": {"status": "ok", "events": [
        windows.process(r"C:\Windows\System32\cmd.exe", "cmd /c something-else", 500, 4242),
        windows.process(r"C:\Windows\System32\net1.exe", "net1 user", 600, 500),
        windows.process(r"C:\Windows\System32\svchost.exe", "svchost -k netsvcs", 700, 4),
    ]}}
    out = run_collect(windows, commands=["unrelated text"])["sysmon_process"]
    assert [e["ProcessId"] for e in out["events"]] == ["500", "600"]
    assert [e["ProcessId"] for e in out["background"]] == ["700"]


def test_a_child_whose_command_is_part_of_the_test_command_is_kept_without_a_process_id(windows):
    windows.logs = {"ps_classic": {"status": "ok", "events": [
        windows.ps_start("powershell.exe -NoProfile -EncodedCommand VwByAGkA")]}}
    out = run_collect(windows, pid=0, commands=["powershell.exe -NoProfile -EncodedCommand VwByAGkA; exit"])
    assert out["ps_classic"]["events"][0]["HostApplication"].endswith("VwByAGkA")
    windows.logs["ps_script"] = {"status": "ok", "events": [
        {"id": 4104, "data": {"ScriptBlockText": "whoami /user"}, "strings": []}]}
    assert len(run_collect(windows)["ps_script"]["events"]) == 1
    assert len(out["ps_classic"]["events"]) == 1


def test_short_text_never_ties_an_event_to_a_test(windows):
    windows.logs = {"ps_classic": {"status": "ok", "events": [windows.ps_start("ps")]}}
    assert run_collect(windows, launched="ps", commands=["ps"])["ps_classic"]["events"] == []


def test_security_log_fields_are_renamed_to_what_sigma_rules_use():
    event = collect.normalise(collect.SOURCE_BY_ID["security_process"], {"id": 4688, "data": {
        "NewProcessName": r"C:\Windows\System32\whoami.exe", "CommandLine": "whoami",
        "ParentProcessName": r"C:\Windows\System32\cmd.exe", "SubjectUserName": "tester",
        "NewProcessId": "0x1f4", "ProcessId": "0x1092"}})
    assert event["Image"].endswith("whoami.exe") and event["ParentImage"].endswith("cmd.exe")
    assert event["ProcessId"] == "500" and event["ParentProcessId"] == "4242" and event["User"] == "tester"


def test_a_single_event_that_powershell_unwrapped_is_still_read(windows):
    windows.logs = {"ps_classic": {"status": "ok", "events":
                    windows.ps_start("powershell.exe -Command whoami /user")}}
    assert run_collect(windows)["ps_classic"]["seen"] == 1


@pytest.mark.parametrize("reply", ["", "not json", "[1, 2]"])
def test_a_reader_that_returns_rubbish_is_an_error_not_an_empty_capture(reply):
    with pytest.raises(collect.CollectError):
        collect.collect(START, START, pid=1, launched="x", commands=["x"], reader=lambda script, timeout: reply)


def test_events_inside_a_denied_log_are_ignored(windows):
    windows.logs = {"security_process": {"status": "denied", "events": [
        {"id": 4688, "data": {"CommandLine": "whoami /user"}, "strings": []}]}}
    assert run_collect(windows)["security_process"]["events"] == []


def test_a_child_started_by_full_path_is_kept_when_it_carries_a_long_line_of_the_test(windows):
    line = "powershell.exe -NoProfile -EncodedCommand VwByAGkAdABl"
    windows.logs = {"ps_classic": {"status": "ok", "events": [
        windows.ps_start("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\" + line),
        windows.ps_start("C:\\Tools\\whoami /user --verbose")]}}
    out = run_collect(windows, pid=0, commands=[line, "whoami /user"])["ps_classic"]
    assert len(out["events"]) == 1 and out["events"][0]["HostApplication"].endswith("VwByAGkAdABl")
