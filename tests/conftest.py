import json
import os
import tempfile

import pytest

# Point the ledger at a throwaway directory before the app module is imported,
# and make sure no switch from the developer's own shell leaks into a test.
os.environ["TRACER_DATA_DIR"] = tempfile.mkdtemp(prefix="tracer-test-")
for name in ("TRACER_ACCESS_TOKEN", "TRACER_RUN", "TRACER_ALLOW_IMPORTED", "TRACER_ATOMICS", "TRACER_HOST"):
    os.environ.pop(name, None)


class FakeWindows:
    """Stands in for the machine: records what was started, and plays back logs.

    `logs` maps a source id to {"status", "events"} in the raw shape the
    PowerShell reader returns. Nothing is ever executed.
    """

    def __init__(self):
        self.started: list = []
        self.logs: dict = {}
        self.pid = 4242
        self.exit_code = 0
        self.fail_on: str | None = None
        self.scripts: list[str] = []

    def launcher(self, argv, timeout):
        self.started.append(argv)
        text = argv if isinstance(argv, str) else " ".join(argv)
        if self.fail_on and self.fail_on in text:
            raise OSError("cannot start")
        return self.pid, self.exit_code, "output"

    def reader(self, script, timeout):
        self.scripts.append(script)
        payload = {}
        for source in ("ps_classic", "ps_script", "security_process", "security_task",
                       "sysmon_process", "sysmon_file", "sysmon_registry"):
            payload[source] = self.logs.get(source, {"status": "ok", "events": []})
        return json.dumps(payload)

    # Convenience builders for raw events.
    @staticmethod
    def ps_start(host_application, time="2026-01-01T00:00:01.0000000Z"):
        block = f"\tNewEngineState=Available\n\tHostName=ConsoleHost\n\tHostApplication={host_application}\n\tEngineVersion=5.1"
        return {"id": 400, "time": time, "data": {}, "strings": ["Available", "None", block]}

    @staticmethod
    def process(image, command_line, pid, parent, time="2026-01-01T00:00:01.0000000Z"):
        return {"id": 1, "time": time, "strings": [], "data": {
            "Image": image, "CommandLine": command_line, "ProcessId": str(pid),
            "ParentProcessId": str(parent), "User": "LAB\\tester"}}


@pytest.fixture()
def windows():
    return FakeWindows()


@pytest.fixture()
def ledger(tmp_path, windows):
    from tracer.ledger import Ledger, Settings
    return Ledger(Settings(data_dir=tmp_path, run_enabled=True),
                  launcher=windows.launcher, reader=windows.reader,
                  windows=True, elevated=False, settle=0)


def guid_for(ledger, technique):
    tests, _ = ledger.tests()
    return next(t.guid for t in tests.values() if t.technique == technique and t.builtin)
