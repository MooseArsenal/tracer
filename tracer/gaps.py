"""Turn a run that left no trace into the steps that would give it one.

"No logs" is only useful if it comes with what to do about it. For a blind
run this module looks at the logs that could have recorded the test, reads
the state each one was in, and returns the changes to make, cheapest first,
with the exact command where there is one.

Tracer shows these commands; it never runs them. They change audit policy or
install software, which is the operator's decision.
"""
from __future__ import annotations

from .collect import SOURCE_BY_ID

# Whatever a test does, it starts a process, so these two always matter.
ALWAYS_RELEVANT = ("security_process", "sysmon_process")

ADMIN = {
    "id": "admin",
    "title": "Start Tracer from an administrator terminal",
    "detail": ("Windows only lets an elevated session read this log. Close Tracer, open "
               "Windows Terminal with 'Run as administrator', and start Tracer again from there."),
    "commands": [],
    "needs_admin": False,
}
AUDIT_PROCESS = {
    "id": "audit_process",
    "title": "Turn on process creation auditing",
    "detail": ("The Security log only records a new process (event 4688) when this audit "
               "policy is on, and only includes its command line when the second setting is on. "
               "Most rules match on the command line."),
    "commands": [
        'auditpol /set /subcategory:"Process Creation" /success:enable',
        'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit" '
        '/v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f',
    ],
    "needs_admin": True,
}
AUDIT_TASK = {
    "id": "audit_task",
    "title": "Turn on auditing of scheduled task changes",
    "detail": "The Security log only records a new scheduled task (event 4698) when this audit policy is on.",
    "commands": ['auditpol /set /subcategory:"Other Object Access Events" /success:enable'],
    "needs_admin": True,
}
SCRIPT_BLOCKS = {
    "id": "script_blocks",
    "title": "Log every PowerShell script block",
    "detail": ("By default Windows records only the script blocks it judges suspicious "
               "(event 4104). This setting records all of them."),
    "commands": [
        'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging" '
        '/v EnableScriptBlockLogging /t REG_DWORD /d 1 /f',
    ],
    "needs_admin": True,
}
SYSMON_INSTALL = {
    "id": "sysmon_install",
    "title": "Install Sysmon",
    "detail": ("Sysmon is a free Microsoft Sysinternals service that records process, file and "
               "registry activity. Download it from Microsoft, then install it. With no "
               "configuration file it records process creation; file and registry events need "
               "a configuration that includes them."),
    "commands": ["sysmon64.exe -accepteula -i"],
    "needs_admin": True,
}
SYSMON_CONFIG = {
    "id": "sysmon_config",
    "title": "Give Sysmon a configuration that records this activity",
    "detail": ("Sysmon is installed and readable but logged nothing from the test, so its "
               "configuration is not recording this kind of event. Load one that includes "
               "FileCreate (event 11) and RegistryEvent (event 13)."),
    "commands": ["sysmon64.exe -c your-config.xml"],
    "needs_admin": True,
}

# source id -> state -> steps. "empty" means readable, with nothing from the test.
_REMEDIES: dict[str, dict[str, tuple[dict, ...]]] = {
    "security_process": {"denied": (ADMIN, AUDIT_PROCESS), "empty": (AUDIT_PROCESS,)},
    "security_task": {"denied": (ADMIN, AUDIT_TASK), "empty": (AUDIT_TASK,)},
    "ps_script": {"empty": (SCRIPT_BLOCKS,)},
    "sysmon_process": {"absent": (SYSMON_INSTALL,), "denied": (ADMIN,), "empty": (SYSMON_CONFIG,)},
    "sysmon_file": {"absent": (SYSMON_INSTALL, SYSMON_CONFIG), "denied": (ADMIN,), "empty": (SYSMON_CONFIG,)},
    "sysmon_registry": {"absent": (SYSMON_INSTALL, SYSMON_CONFIG), "denied": (ADMIN,), "empty": (SYSMON_CONFIG,)},
}
_ORDER = ("admin", "audit_process", "audit_task", "script_blocks", "sysmon_install", "sysmon_config")
_STATE_WORDS = {
    "absent": "is not installed here",
    "denied": "exists, but this session is not allowed to read it",
    "error": "could not be read",
    "empty": "was readable but held nothing from the test",
}


def _state(entry: dict) -> str:
    status = entry.get("status", "error")
    if status == "ok":
        return "ok" if entry.get("events") else "empty"
    return status


def relevant_sources(rules: list[dict]) -> list[str]:
    """The logs that could have recorded this test: process creation always,
    plus whatever the rules written for the technique read."""
    wanted = list(ALWAYS_RELEVANT)
    for rule in rules:
        for source in rule.get("sources", []):
            if source in SOURCE_BY_ID and source not in wanted:
                wanted.append(source)
    return wanted


def next_steps(verdict: str, collected: dict, rules: list[dict]) -> dict | None:
    """What to change so a blind run stops being blind. None for any other verdict."""
    if verdict != "blind":
        return None
    findings = []
    steps: dict[str, dict] = {}
    for source_id in relevant_sources(rules):
        state = _state(collected.get(source_id, {}))
        if state == "ok":
            continue
        source = SOURCE_BY_ID[source_id]
        findings.append({"source": source_id, "title": source.title, "state": state,
                         "text": f"{source.title} {_STATE_WORDS.get(state, 'could not be read')}."})
        for step in _REMEDIES.get(source_id, {}).get(state, ()):
            entry = steps.setdefault(step["id"], {**step, "commands": list(step["commands"]), "for": []})
            if source.title not in entry["for"]:
                entry["for"].append(source.title)
    ordered = [steps[key] for key in _ORDER if key in steps]
    if not ordered:
        summary = ("Every log that could have recorded this test was read and held nothing from it. "
                   "Check that the test did what it says, then run it again.")
    elif any(step["id"] == "admin" for step in ordered):
        summary = ("Nothing recorded this test because the logs that would have are out of reach. "
                   "Start with the first step; it is often the only one needed.")
    else:
        summary = "Nothing recorded this test because the logs that would have are not switched on."
    return {"summary": summary, "findings": findings, "steps": ordered}
