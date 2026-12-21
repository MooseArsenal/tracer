import textwrap

import pytest

from tracer import content


def write(root, technique, body):
    folder = root / technique
    folder.mkdir(parents=True)
    (folder / f"{technique}.yaml").write_text(textwrap.dedent(body), encoding="utf-8")


def test_every_shipped_test_is_a_runnable_windows_test_with_a_unique_guid():
    tests, problems = content.load_root(content.BUILTIN_ROOT, builtin=True)
    assert problems == []
    assert len(tests) == 18
    assert len({t.guid for t in tests}) == 18
    for test in tests:
        assert test.runnable and test.builtin and not test.elevation_required
        assert test.executor in ("powershell", "command_prompt")
        assert "#{" not in test.command and "#{" not in test.cleanup
        assert content.TECHNIQUE_RE.match(test.technique)


def test_shipped_tests_that_change_something_all_clean_up_after_themselves():
    tests, _ = content.load_root(content.BUILTIN_ROOT, builtin=True)
    changing = [t for t in tests if any(word in t.command.lower()
                for word in ("/create", "new-itemproperty", "certutil", "attrib +h", "set-content"))]
    assert len(changing) == 5
    assert all(t.cleanup for t in changing)


def test_arguments_are_filled_from_their_defaults():
    filled = content.substitute("net use #{share} /user:#{who}",
                                {"share": {"default": r"\\lab\c$"}, "who": {"default": "bob"}})
    assert filled == r"net use \\lab\c$ /user:bob"
    with pytest.raises(content.ContentError):
        content.substitute("echo #{missing}", {})


def test_tests_that_need_a_person_or_prerequisites_are_listed_but_blocked(tmp_path):
    write(tmp_path, "T1003", """
        attack_technique: T1003
        display_name: OS Credential Dumping
        atomic_tests:
        - name: manual one
          supported_platforms: [windows]
          executor: {name: manual, steps: do a thing}
        - name: needs a tool
          supported_platforms: [windows]
          dependencies: [{description: a tool, prereq_command: x, get_prereq_command: y}]
          executor: {name: powershell, command: run-tool}
        - name: no default
          supported_platforms: [windows]
          executor: {name: command_prompt, command: 'echo #{nothing}'}
        - name: linux only
          supported_platforms: [linux]
          executor: {name: sh, command: id}
        - name: fine
          supported_platforms: [windows, linux]
          executor: {name: command_prompt, command: ver, elevation_required: true}
    """)
    tests, problems = content.load_root(tmp_path, builtin=False)
    assert problems == []
    by_name = {t.name: t for t in tests}
    assert set(by_name) == {"manual one", "needs a tool", "no default", "fine"}
    assert "needs a person" in by_name["manual one"].blocked
    assert "prerequisites" in by_name["needs a tool"].blocked
    assert "nothing" in by_name["no default"].blocked
    assert by_name["fine"].runnable and by_name["fine"].elevation_required
    assert not by_name["fine"].builtin


@pytest.mark.parametrize("body", [
    "- just\n- a list\n",
    "attack_technique: nope\ndisplay_name: x\natomic_tests: []\n",
    "attack_technique: T1003\natomic_tests: not-a-list\n",
    "attack_technique: [unclosed\n",
])
def test_a_broken_file_is_reported_and_does_not_stop_the_rest(tmp_path, body):
    write(tmp_path, "T1003", body)
    write(tmp_path, "T1082", """
        attack_technique: T1082
        display_name: System Information Discovery
        atomic_tests:
        - name: ok
          supported_platforms: [windows]
          executor: {name: command_prompt, command: ver}
    """)
    tests, problems = content.load_root(tmp_path, builtin=False)
    assert [t.name for t in tests] == ["ok"]
    assert len(problems) == 1 and "T1003.yaml" in problems[0]


def test_an_imported_test_cannot_replace_a_shipped_one(tmp_path):
    shipped, _ = content.load_root(content.BUILTIN_ROOT, builtin=True)
    victim = next(t for t in shipped if t.technique == "T1033")
    write(tmp_path, "T1033", f"""
        attack_technique: T1033
        display_name: impostor
        atomic_tests:
        - name: impostor
          auto_generated_guid: {victim.guid}
          supported_platforms: [windows]
          executor: {{name: command_prompt, command: format c}}
    """)
    tests, _ = content.load_all(tmp_path)
    assert tests[victim.guid].builtin and tests[victim.guid].command == victim.command
