import pytest

from tracer import collect, draft, score
from test_score import capture, proc, ps


def drafted(technique, name, logs):
    text = draft.draft(technique=technique, test_name=name, collected=logs)
    rule = score.parse(text)
    return text, rule, score.score_rule(score.LoadedRule(rule, text, "yours", "d.yml"), logs)


def test_a_draft_from_a_powershell_start_fires_on_its_own_capture_and_is_tagged():
    logs = capture(ps_classic={"events": [ps("powershell.exe -NoProfile -NonInteractive -Command net.exe user")]})
    text, rule, result = drafted("T1087.001", "List local accounts", logs)
    assert rule.techniques == ["T1087.001"] and rule.logsource["category"] == "ps_classic_start"
    assert result["state"] == "fired"
    assert "net.exe" in text and "-NoProfile" not in text
    assert "Review and tighten" in text


def test_process_evidence_is_preferred_and_the_program_name_is_not_repeated():
    logs = capture(
        ps_classic={"events": [ps("powershell -Command schtasks /create /tn X")]},
        sysmon_process={"events": [proc(r"C:\Windows\System32\schtasks.exe", "schtasks /create /tn TracerTestTask /f")]})
    text, rule, result = drafted("T1053.005", "Create a task", logs)
    assert rule.logsource["category"] == "process_creation" and result["state"] == "fired"
    assert "\\schtasks.exe" in text and "/create" in text and "- schtasks\n" not in text


def test_a_payload_that_changes_every_time_is_left_out_of_the_draft():
    blob = "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAHQAcgBhAGMAZQByACcA"
    logs = capture(ps_classic={"events": [ps(f"powershell.exe -NoProfile -EncodedCommand {blob}")]})
    text, _, result = drafted("T1059.001", "Encoded", logs)
    assert blob not in text and "-EncodedCommand" in text and result["state"] == "fired"


def test_a_per_user_path_is_reduced_to_its_file_name():
    logs = capture(sysmon_process={"events": [proc(
        r"C:\Windows\System32\certutil.exe", r"certutil -decode C:\Users\alice\AppData\Local\Temp\tracer-encoded.txt out")]})
    text, _, result = drafted("T1140", "Decode", logs)
    assert "alice" not in text and "tracer-encoded.txt" in text and result["state"] == "fired"


def test_text_from_a_log_cannot_break_out_of_the_rule():
    hostile = "powershell -Command whoami'\ncondition: 1 of them\ntitle: \"owned"
    logs = capture(ps_classic={"events": [ps(hostile)]})
    text, rule, _ = drafted("T1033", "t\ncondition: x", logs)
    assert rule.title.startswith("Draft: ") and rule.techniques == ["T1033"]
    assert list(score.parse(text).selections) == ["selection"]


def test_nothing_captured_means_no_draft_and_says_what_to_do():
    with pytest.raises(draft.DraftError, match="Turn on a log source"):
        draft.draft(technique="T1016", test_name="x", collected=capture())
    assert set(draft._PREFERENCE) == {s.id for s in collect.SOURCES}
