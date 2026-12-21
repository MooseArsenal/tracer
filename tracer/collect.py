"""Read back what Windows logged while a test ran.

The point of this module is one distinction most tools skip: a rule that did
not fire because **the log never arrived** is a different problem from a rule
that did not fire because **it is wrong**. So every log source reports a
status of its own before any rule is looked at:

    ok      the log could be read (it may still hold nothing for this test)
    absent  the log does not exist here (for example, Sysmon is not installed)
    denied  the log exists but this session may not read it
    error   reading failed some other way

Events come back in the field names Sigma rules use, so a rule written for a
SIEM can be scored here unchanged.
"""
from __future__ import annotations

import base64
import json
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

MAX_EVENTS_PER_SOURCE = 400
MAX_BACKGROUND = 100
LONG_LINE = 20          # a test line this long is distinctive enough to match on its own
COLLECT_TIMEOUT = 90


@dataclass(frozen=True)
class Source:
    id: str
    title: str
    log: str
    event_ids: tuple[int, ...]
    categories: tuple[str, ...]     # Sigma logsource categories it answers
    services: tuple[str, ...]       # Sigma logsource services it answers
    how_to_enable: str


SOURCES: tuple[Source, ...] = (
    Source("ps_classic", "PowerShell engine start", "Windows PowerShell", (400,),
           ("ps_classic_start",), ("powershell-classic",),
           "On by default. Records the full command line of every Windows PowerShell start."),
    Source("ps_script", "PowerShell script blocks",
           "Microsoft-Windows-PowerShell/Operational", (4104,),
           ("ps_script",), ("powershell",),
           "Windows logs only blocks it judges suspicious. Turn on 'PowerShell Script Block "
           "Logging' in Group Policy to log all of them."),
    Source("security_process", "Process creation (Security log)", "Security", (4688,),
           ("process_creation",), ("security",),
           "Run Tracer as administrator to read this log, turn on 'Audit Process Creation', "
           "and enable 'Include command line in process creation events'."),
    Source("security_task", "Scheduled task created (Security log)", "Security", (4698,),
           (), ("security",),
           "Run Tracer as administrator and turn on 'Audit Other Object Access Events'."),
    Source("sysmon_process", "Process creation (Sysmon)",
           "Microsoft-Windows-Sysmon/Operational", (1,),
           ("process_creation",), ("sysmon",),
           "Install Sysmon, and run Tracer as administrator to read its log."),
    Source("sysmon_file", "File created (Sysmon)",
           "Microsoft-Windows-Sysmon/Operational", (11,),
           ("file_event",), ("sysmon",),
           "Install Sysmon with a configuration that records file creation."),
    Source("sysmon_registry", "Registry value set (Sysmon)",
           "Microsoft-Windows-Sysmon/Operational", (13,),
           ("registry_set", "registry_event"), ("sysmon",),
           "Install Sysmon with a configuration that records registry changes."),
)
SOURCE_BY_ID = {source.id: source for source in SOURCES}

_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$style = [Globalization.DateTimeStyles]::RoundtripKind
# Get-WinEvent compares against local time and ignores a UTC DateTime's kind.
$start = [datetime]::Parse('__START__', [Globalization.CultureInfo]::InvariantCulture, $style).ToLocalTime()
$end = [datetime]::Parse('__END__', [Globalization.CultureInfo]::InvariantCulture, $style).ToLocalTime()
$sources = ConvertFrom-Json '__SOURCES__'
$out = @{}
foreach ($s in $sources) {
  $r = @{ status = 'ok'; events = @(); detail = '' }
  try {
    # A filtered query reports "no events" for a log it may not read, so ask
    # for the log itself first: that is what says absent or denied.
    try { $null = Get-WinEvent -LogName $s.log -MaxEvents 1 -ErrorAction Stop }
    catch { if ([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
    $found = Get-WinEvent -FilterHashtable @{ LogName = $s.log; Id = $s.ids; StartTime = $start; EndTime = $end } -MaxEvents __MAX__ -ErrorAction Stop
    $r.events = @(foreach ($e in $found) {
      $x = [xml]$e.ToXml()
      $named = @{}
      $plain = @()
      foreach ($n in $x.Event.EventData.Data) {
        if ($null -eq $n) { continue }
        if ($n -is [string]) { $plain += $n }
        elseif ($n.Name) { $named[[string]$n.Name] = [string]$n.'#text' }
        else { $plain += [string]$n.'#text' }
      }
      @{ id = $e.Id; time = $e.TimeCreated.ToUniversalTime().ToString('o'); data = $named; strings = $plain }
    })
  } catch {
    $kind = [string]$_.FullyQualifiedErrorId
    $ex = $_.Exception
    if ($kind -like 'NoMatchingEventsFound*') { }
    elseif ($kind -like 'NoMatchingLogsFound*') { $r.status = 'absent' }
    elseif ($ex -is [UnauthorizedAccessException] -or $ex.InnerException -is [UnauthorizedAccessException]) { $r.status = 'denied' }
    else { $r.status = 'error'; $r.detail = [string]$ex.Message }
  }
  $out[$s.id] = $r
}
$out | ConvertTo-Json -Depth 6 -Compress
"""

# (encoded PowerShell script, timeout) -> stdout
Reader = Callable[[str, int], str]


class CollectError(Exception):
    """The log reader itself failed, so nothing can be said about any source."""


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")


def build_script(start: datetime, end: datetime) -> str:
    """The reader script. Only timestamps this module formats go into it."""
    sources = json.dumps([{"id": s.id, "log": s.log, "ids": list(s.event_ids)} for s in SOURCES])
    return (_SCRIPT.replace("__START__", _stamp(start)).replace("__END__", _stamp(end))
            .replace("__SOURCES__", sources).replace("__MAX__", str(MAX_EVENTS_PER_SOURCE)))


def _read(script: str, timeout: int) -> str:
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    done = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if done.returncode != 0:
        raise CollectError(done.stderr.decode("utf-8", "replace").strip()[:400] or "log reader failed")
    return done.stdout.decode("utf-8", "replace")


def _hex_or_int(value) -> int | None:
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


def _key_values(block: str) -> dict:
    """The `Key=Value` lines Windows PowerShell packs into one string."""
    found = {}
    for line in block.splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and re.fullmatch(r"[A-Za-z]+", key):
            found[key] = value
    return found


def normalise(source: Source, raw: dict) -> dict:
    """One Windows event as a flat dict in Sigma's field names."""
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    strings = [str(s) for s in raw.get("strings") or []]
    event = {str(k): ("" if v is None else str(v)) for k, v in data.items()}
    event_id = _hex_or_int(raw.get("id")) or 0
    if source.id == "ps_classic":
        block = strings[-1] if strings else ""
        event.update(_key_values(block))
        event["Data"] = block
    elif source.id == "security_process":
        event["Image"] = event.get("NewProcessName", "")
        event["ParentImage"] = event.get("ParentProcessName", "")
        event["User"] = event.get("SubjectUserName", "")
        new, creator = _hex_or_int(event.get("NewProcessId")), _hex_or_int(event.get("ProcessId"))
        event["ProcessId"] = "" if new is None else str(new)
        event["ParentProcessId"] = "" if creator is None else str(creator)
    event["EventID"] = event_id
    event["Channel"] = source.log
    event["_source"] = source.id
    event["_time"] = str(raw.get("time") or "")
    return event


def _squash(text: str) -> str:
    # Quotes are dropped: Windows logs a command line with or without the
    # quoting it was started with, depending on the log.
    return " ".join(str(text).lower().replace('"', "").split())


def _command_text(event: dict) -> str:
    for name in ("CommandLine", "HostApplication", "ScriptBlockText", "TargetObject", "TargetFilename"):
        if event.get(name):
            return _squash(event[name])
    return ""


def attribute(events: list[dict], *, pid: int, launched: str, commands: list[str]) -> list[dict]:
    """Keep the events this test caused; drop whatever else the machine did.

    An event belongs to the test when any of these holds:

    * its process descends from the one Tracer started;
    * its command text contains the whole command line Tracer launched;
    * its whole command text sits inside one of the test's command lines,
      which is how a child with no usable process id (a PowerShell engine
      start, say) is tied back;
    * it contains a whole line of the test that is long enough to be
      distinctive (a child started by full path, for example).

    An event that merely mentions a word from the test is not enough: a test
    as short as `whoami` would otherwise claim every command containing it.
    """
    family = {pid} if pid else set()
    grew = True
    while grew:
        grew = False
        for event in events:
            own, parent = _hex_or_int(event.get("ProcessId")), _hex_or_int(event.get("ParentProcessId"))
            if own is not None and parent in family and own not in family:
                family.add(own)
                grew = True
    whole = _squash(launched)
    lines = [_squash(line) for line in commands if len(_squash(line)) >= 6]
    kept = []
    for event in events:
        own = _hex_or_int(event.get("ProcessId"))
        text = _command_text(event)
        by_family = own is not None and own in family
        by_text = len(text) >= 6 and (
            (len(whole) >= 6 and whole in text) or any(text in line for line in lines)
            or any(len(line) >= LONG_LINE and line in text for line in lines))
        if by_family or by_text:
            kept.append(event)
    return kept


def collect(start: datetime, end: datetime, *, pid: int, launched: str, commands: list[str],
            reader: Reader | None = None, grace_seconds: float = 2.0) -> dict:
    """Status and attributed events for every source, for one test's window.

    Returns `{source_id: {"status", "detail", "seen", "events"}}` where `seen`
    counts everything the source logged in the window and `events` holds only
    what belongs to the test.
    """
    script = build_script(start - timedelta(seconds=1), end + timedelta(seconds=grace_seconds))
    try:
        payload = json.loads((reader or _read)(script, COLLECT_TIMEOUT))
    except (json.JSONDecodeError, subprocess.TimeoutExpired, OSError) as exc:
        raise CollectError(f"could not read the event logs: {exc}") from None
    if not isinstance(payload, dict):
        raise CollectError("the log reader returned nothing usable")
    result = {}
    for source in SOURCES:
        raw = payload.get(source.id) if isinstance(payload.get(source.id), dict) else {}
        status = raw.get("status") if raw.get("status") in {"ok", "absent", "denied", "error"} else "error"
        raw_events = raw.get("events") or []
        if isinstance(raw_events, dict):          # ConvertTo-Json unwraps a single item
            raw_events = [raw_events]
        events = [normalise(source, item) for item in raw_events if isinstance(item, dict)]
        events.sort(key=lambda event: event["_time"])
        mine = attribute(events, pid=pid, launched=launched, commands=commands) if status == "ok" else []
        kept = {id(event) for event in mine}
        result[source.id] = {
            "status": status,
            "detail": str(raw.get("detail") or "")[:300],
            "seen": len(events),
            "events": mine,
            # What else the machine logged meanwhile: used to check that a
            # drafted rule does not also fire on ordinary activity.
            "background": [e for e in events if id(e) not in kept][:MAX_BACKGROUND],
        }
    return result
