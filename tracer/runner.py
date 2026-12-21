"""Run one test on this machine and record exactly when it ran.

This module starts real processes. Three things keep that contained:

* It only runs on Windows, and only when the caller says execution is
  enabled (the server reads that from the environment; see `server.config`).
* Imported tests, which are someone else's commands, need a second switch.
  The shipped tests are harmless and need only the first.
* A test that asks for elevation is refused unless this process is already
  elevated. Tracer never tries to elevate.

The cleanup command always runs, even when the test fails or times out.
"""
from __future__ import annotations

import ctypes
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from .content import AtomicTest

TIMEOUT_SECONDS = 60
OUTPUT_LIMIT = 4_000

# (command line, timeout) -> (pid, exit code, combined output)
Launcher = Callable[[list[str] | str, int], tuple[int, int | None, str]]


class RunRefused(Exception):
    """The test was not started. The message says why, for the user."""


@dataclass(frozen=True)
class Execution:
    started: datetime
    ended: datetime
    pid: int
    exit_code: int | None      # None when it timed out
    output: str
    cleanup_exit_code: int | None
    command_line: str

    @property
    def timed_out(self) -> bool:
        return self.exit_code is None


def is_windows() -> bool:
    return sys.platform == "win32"


def is_elevated() -> bool:
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def command_line(test: AtomicTest, text: str) -> list[str] | str:
    """How a test's command is handed to Windows.

    PowerShell gets the text as one argument. cmd.exe gets a single string:
    `/s /c "..."` is the one form in which cmd leaves inner quotes alone.
    """
    if test.executor == "powershell":
        return ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", text]
    joined = " & ".join(line.strip() for line in text.splitlines() if line.strip())
    return f'cmd.exe /d /s /c "{joined}"'


def _launch(argv: list[str] | str, timeout: int) -> tuple[int, int | None, str]:
    process = subprocess.Popen(
        argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
        text=True, encoding="utf-8", errors="replace",
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        output, _ = process.communicate(timeout=timeout)
        return process.pid, process.returncode, output or ""
    except subprocess.TimeoutExpired:
        process.kill()
        output, _ = process.communicate()
        return process.pid, None, output or ""


def check(test: AtomicTest, *, enabled: bool, allow_imported: bool,
          windows: bool | None = None, elevated: bool | None = None) -> None:
    """Raise RunRefused unless this test may be started here, now."""
    if not enabled:
        raise RunRefused("Running tests is switched off. Start Tracer with TRACER_RUN=1 on a lab machine.")
    if not (is_windows() if windows is None else windows):
        raise RunRefused("Tests run on Windows only.")
    if not test.runnable:
        raise RunRefused(f"This test cannot run unattended: it {test.blocked}.")
    if not test.builtin and not allow_imported:
        raise RunRefused(
            "Imported tests are switched off. They run commands Tracer did not write; "
            "set TRACER_ALLOW_IMPORTED=1 on a lab machine to allow them.")
    if test.elevation_required and not (is_elevated() if elevated is None else elevated):
        raise RunRefused("This test needs an administrator session, and Tracer is not running as one.")


def run(test: AtomicTest, *, enabled: bool, allow_imported: bool = False,
        launcher: Launcher | None = None, timeout: int = TIMEOUT_SECONDS,
        windows: bool | None = None, elevated: bool | None = None,
        settle: float = 0.0) -> Execution:
    """Run the test, then its cleanup. Returns what happened and when."""
    check(test, enabled=enabled, allow_imported=allow_imported, windows=windows, elevated=elevated)
    launch = launcher or _launch
    line = command_line(test, test.command)
    started = datetime.now(timezone.utc)
    pid, exit_code, output = 0, None, ""
    cleanup_code: int | None = None
    try:
        pid, exit_code, output = launch(line, timeout)
    finally:
        ended = datetime.now(timezone.utc)
        if test.cleanup:
            if settle:
                time.sleep(settle)     # keep cleanup's events out of the test's window
            try:
                _, cleanup_code, _ = launch(command_line(test, test.cleanup), timeout)
            except OSError:
                cleanup_code = None
    return Execution(
        started=started, ended=ended, pid=pid, exit_code=exit_code,
        output=output[-OUTPUT_LIMIT:], cleanup_exit_code=cleanup_code,
        command_line=line if isinstance(line, str) else subprocess.list2cmdline(line),
    )
