from tracer import collect, score

RULE = """title: {title}
id: 11111111-1111-1111-1111-{n:012d}
tags: [attack.{tag}]
logsource: {logsource}
detection:
  selection:
    {field}: '{value}'
  condition: selection
"""


def rule(n=1, title="r", tag="t1033", logsource="{product: windows, category: ps_classic_start}",
         field="Data|contains", value="whoami"):
    text = RULE.format(n=n, title=title, tag=tag, logsource=logsource, field=field, value=value)
    return score.LoadedRule(score.parse(text), text, "yours", f"{n}.yml")


def capture(**sources):
    out = {s.id: {"status": "ok", "detail": "", "seen": 0, "events": [], "background": []} for s in collect.SOURCES}
    for source_id, value in sources.items():
        out[source_id].update(value)
    return out


def ps(text):
    return {"EventID": 400, "Channel": "Windows PowerShell", "_source": "ps_classic", "_time": "t",
            "Data": f"HostApplication={text}", "HostApplication": text}


def proc(image, line):
    return {"EventID": 1, "_source": "sysmon_process", "_time": "t", "Image": image, "CommandLine": line}


def test_the_shipped_rules_all_load_and_each_names_a_technique():
    rules, problems = score.load_rules((score.BUILTIN_RULES, "starter"))
    assert problems == [] and len(rules) == 15
    assert all(r.rule.techniques and score.sources_for(r.rule) for r in rules)


def test_a_rules_logsource_decides_which_logs_it_may_read():
    assert score.sources_for(rule().rule) == ["ps_classic"]
    assert score.sources_for(rule(logsource="{product: windows, category: process_creation}").rule) == [
        "security_process", "sysmon_process"]
    assert score.sources_for(rule(logsource="{product: windows, service: sysmon}").rule) == [
        "sysmon_process", "sysmon_file", "sysmon_registry"]
    assert score.sources_for(rule(logsource="{product: linux, category: process_creation}").rule) == []
    assert len(score.sources_for(rule(logsource="{product: windows}").rule)) == len(collect.SOURCES)


def test_detected_when_a_rule_for_the_technique_fires():
    out = score.score_run("T1033", capture(ps_classic={"events": [ps("powershell -Command whoami")]}), [rule()])
    assert out["verdict"] == "detected" and out["rules"][0]["state"] == "fired"
    assert out["rules"][0]["example"]["HostApplication"].endswith("whoami")


def test_missed_and_says_the_rule_read_the_log_but_did_not_match():
    out = score.score_run("T1033", capture(ps_classic={"events": [ps("powershell -Command hostname")]}), [rule()])
    assert out["verdict"] == "missed" and out["rules"][0]["state"] == "silent"
    assert "did not match" in out["why"]


def test_missed_and_says_there_is_no_rule_when_none_covers_the_technique():
    out = score.score_run("T1087.001", capture(ps_classic={"events": [ps("net user")]}), [rule()])
    assert out["verdict"] == "missed" and out["rules"] == [] and "no rule" in out["why"]


def test_blind_when_nothing_arrived_and_the_rule_is_not_blamed():
    out = score.score_run("T1033", capture(sysmon_process={"status": "absent"}), [rule()])
    assert out["verdict"] == "blind" and out["rules"][0]["state"] == "blind"
    assert "No rule could have caught it" in out["why"]


def test_a_rule_whose_only_log_is_missing_is_no_log_not_silent():
    process_rule = rule(logsource="{product: windows, category: process_creation}",
                        field="Image|endswith", value="\\\\whoami.exe")
    logs = capture(ps_classic={"events": [ps("whoami")]}, sysmon_process={"status": "absent"},
                   security_process={"status": "denied"})
    out = score.score_run("T1033", logs, [process_rule])
    assert out["rules"][0]["state"] == "no_log"
    assert out["verdict"] == "missed" and "missing here" in out["why"]


def test_a_rule_never_reads_a_log_its_logsource_does_not_name():
    # The process event would match on CommandLine, but this rule is for PowerShell starts.
    wrong_log = rule(field="CommandLine|contains", value="whoami")
    logs = capture(sysmon_process={"events": [proc(r"C:\Windows\System32\whoami.exe", "whoami")]})
    assert score.score_run("T1033", logs, [wrong_log])["rules"][0]["state"] == "blind"


def test_a_rule_for_another_technique_that_fires_is_reported_but_does_not_count():
    other = rule(tag="t1059.001")
    out = score.score_run("T1033", capture(ps_classic={"events": [ps("whoami")]}), [other])
    assert out["verdict"] == "missed" and [r["title"] for r in out["other_fired"]] == ["r"]


def test_matches_on_unrelated_activity_are_counted_separately():
    logs = capture(ps_classic={"events": [ps("whoami")], "background": [ps("whoami /groups"), ps("dir")]})
    result = score.score_rule(rule(), logs)
    assert result["matched"] == 1 and result["background_matches"] == 1


def test_your_rule_wins_over_a_starter_rule_with_the_same_id(tmp_path):
    starter = next(score.BUILTIN_RULES.glob("whoami_from_powershell.yml")).read_text(encoding="utf-8")
    (tmp_path / "mine.yml").write_text(starter.replace("Whoami Run From PowerShell", "Mine"), encoding="utf-8")
    (tmp_path / "broken.yml").write_text("title: x\ndetection: 5\n", encoding="utf-8")
    rules, problems = score.load_rules((tmp_path, "yours"), (score.BUILTIN_RULES, "starter"))
    assert len(rules) == 15 and len(problems) == 1 and "broken.yml" in problems[0]
    assert [r.origin for r in rules if r.rule.title == "Mine"] == ["yours"]
    assert not any(r.rule.title == "Whoami Run From PowerShell" for r in rules)


# ── what to do about a blind run ─────────────────────────────────
def _logs(**states):
    """Every source readable and empty, except the ones named."""
    from tracer.collect import SOURCES
    out = {s.id: {"status": "ok", "detail": "", "seen": 0, "events": [], "background": []} for s in SOURCES}
    for source, status in states.items():
        out[source]["status"] = status
    return out


def test_only_a_blind_run_gets_next_steps():
    from tracer import gaps
    assert gaps.next_steps("missed", _logs(), []) is None
    assert gaps.next_steps("detected", _logs(), []) is None


def test_an_ordinary_session_is_told_to_elevate_first_then_audit_then_sysmon():
    from tracer import gaps
    logs = _logs(security_process="denied", security_task="denied", sysmon_process="absent",
                 sysmon_file="absent", sysmon_registry="absent")
    out = gaps.next_steps("blind", logs, [])
    assert [s["id"] for s in out["steps"]] == ["admin", "audit_process", "sysmon_install"]
    assert out["steps"][0]["commands"] == [] and "administrator" in out["steps"][0]["title"]
    assert any("auditpol" in c and "Process Creation" in c for c in out["steps"][1]["commands"])
    assert any("ProcessCreationIncludeCmdLine_Enabled" in c for c in out["steps"][1]["commands"])
    assert {f["source"] for f in out["findings"]} == {"security_process", "sysmon_process"}
    assert "out of reach" in out["summary"]


def test_a_readable_but_silent_security_log_points_at_audit_policy_only():
    from tracer import gaps
    out = gaps.next_steps("blind", _logs(sysmon_process="absent"), [])
    assert [s["id"] for s in out["steps"]] == ["audit_process", "sysmon_install"]
    assert "not switched on" in out["summary"]


def test_the_logs_a_techniques_rules_read_are_included():
    from tracer import gaps
    rules = [{"sources": ["sysmon_registry"]}, {"sources": ["security_task"]}]
    out = gaps.next_steps("blind", _logs(sysmon_process="absent", sysmon_registry="absent",
                                         security_task="denied"), rules)
    ids = [s["id"] for s in out["steps"]]
    assert ids == ["admin", "audit_process", "audit_task", "sysmon_install", "sysmon_config"]
    install = next(s for s in out["steps"] if s["id"] == "sysmon_install")
    assert install["for"] == ["Process creation (Sysmon)", "Registry value set (Sysmon)"]
    assert all(s["needs_admin"] for s in out["steps"] if s["commands"])
