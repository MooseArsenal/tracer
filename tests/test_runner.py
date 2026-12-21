import pytest

from tracer import content, runner


def make(**changes):
    base = dict(guid="g", technique="T1033", technique_name="n", name="t", description="",
                executor="powershell", command="whoami", cleanup="", elevation_required=False,
                builtin=True)
    return content.AtomicTest(**{**base, **changes})


def test_nothing_runs_unless_running_is_switched_on(windows):
    with pytest.raises(runner.RunRefused, match="TRACER_RUN"):
        runner.run(make(), enabled=False, launcher=windows.launcher, windows=True)
    assert windows.started == []


@pytest.mark.parametrize("test, kwargs, expected", [
    (make(), dict(windows=False), "Windows only"),
    (make(builtin=False), dict(windows=True), "TRACER_ALLOW_IMPORTED"),
    (make(elevation_required=True), dict(windows=True, elevated=False), "administrator"),
    (make(blocked="needs prerequisites installed first"), dict(windows=True), "prerequisites"),
])
def test_refusals_start_nothing(windows, test, kwargs, expected):
    with pytest.raises(runner.RunRefused, match=expected):
        runner.run(test, enabled=True, launcher=windows.launcher, **kwargs)
    assert windows.started == []


def test_an_imported_test_runs_only_with_the_second_switch(windows):
    done = runner.run(make(builtin=False), enabled=True, allow_imported=True,
                      launcher=windows.launcher, windows=True)
    assert done.pid == 4242 and len(windows.started) == 1


def test_an_elevated_session_may_run_a_test_that_needs_one(windows):
    runner.run(make(elevation_required=True), enabled=True, launcher=windows.launcher,
               windows=True, elevated=True)
    assert len(windows.started) == 1


def test_powershell_gets_the_command_as_one_argument_and_cmd_as_one_quoted_string():
    assert runner.command_line(make(), "whoami /user") == [
        "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "whoami /user"]
    line = runner.command_line(make(executor="command_prompt"), 'echo "a b"\n\n  ver  \n')
    assert line == 'cmd.exe /d /s /c "echo "a b" & ver"'


def test_cleanup_runs_after_the_test_and_its_result_is_kept(windows):
    done = runner.run(make(cleanup="undo"), enabled=True, launcher=windows.launcher, windows=True)
    assert [argv[-1] for argv in windows.started] == ["whoami", "undo"]
    assert done.cleanup_exit_code == 0 and done.started <= done.ended


def test_cleanup_still_runs_when_the_test_cannot_start(windows):
    windows.fail_on = "whoami"
    with pytest.raises(OSError):
        runner.run(make(cleanup="undo"), enabled=True, launcher=windows.launcher, windows=True)
    assert windows.started[-1][-1] == "undo"


def test_a_timeout_is_recorded_not_raised(windows):
    windows.exit_code = None
    done = runner.run(make(), enabled=True, launcher=windows.launcher, windows=True)
    assert done.timed_out
