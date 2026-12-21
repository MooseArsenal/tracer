"""Draft a Sigma rule from what a test actually left in the logs.

No model is involved. The draft is built from the captured event with plain
rules of thumb, then scored straight away against the same capture and
against everything else the machine logged in that window. It is a starting
point for a person to tighten, and says so in the rule itself.
"""
from __future__ import annotations

import re
import uuid

import yaml

from .collect import SOURCE_BY_ID

# Best evidence first: the log most rules are written for, then the fallbacks.
_PREFERENCE = ("sysmon_process", "security_process", "ps_classic", "ps_script",
               "sysmon_registry", "sysmon_file", "security_task")
_SHELL_NOISE = {"-noprofile", "-noninteractive", "-command", "-nop", "-noni", "/d", "/s", "/c",
                "&", "|", "powershell", "powershell.exe", "cmd", "cmd.exe"}
MAX_TOKENS = 3


class DraftError(Exception):
    """Nothing was captured that a rule could be written from."""


def _tokens(command: str) -> list[str]:
    """The few pieces of a command line worth matching on."""
    found: list[str] = []
    for piece in re.findall(r"'[^']*'|\"[^\"]*\"|\S+", command):
        piece = piece.strip("'\"")
        low = piece.lower()
        if low in _SHELL_NOISE or len(piece) < 3:
            continue
        if re.fullmatch(r"[a-z]:\\windows\\.*\\(powershell|cmd)\.exe", low):
            continue
        # A long Base64 blob changes every time; match the switch, not the payload.
        if len(piece) > 24 and re.fullmatch(r"[A-Za-z0-9+/=]+", piece):
            continue
        # Temp and profile paths differ per user; keep only the file name.
        if "%" in piece or re.match(r"(?i)[a-z]:\\users\\", piece):
            piece = piece.replace("/", "\\").rsplit("\\", 1)[-1]
            if len(piece) < 3:
                continue
        if piece not in found:
            found.append(piece)
    return found[:MAX_TOKENS]


def _detection(source_id: str, event: dict) -> tuple[str, dict]:
    """(Sigma category, selection) for one captured event."""
    if source_id in ("sysmon_process", "security_process"):
        selection: dict = {}
        image = event.get("Image", "")
        if image:
            selection["Image|endswith"] = "\\" + image.replace("/", "\\").rsplit("\\", 1)[-1]
        tokens = _tokens(event.get("CommandLine", ""))
        if image and tokens and tokens[0].lower().rsplit("\\", 1)[-1].split(".")[0] in image.lower():
            tokens = tokens[1:]            # the program name is already in Image
        if tokens:
            selection["CommandLine|contains|all"] = tokens
        return "process_creation", selection
    if source_id == "ps_classic":
        tokens = _tokens(event.get("HostApplication", ""))
        return "ps_classic_start", ({"HostApplication|contains|all": tokens} if tokens else {})
    if source_id == "ps_script":
        tokens = _tokens(event.get("ScriptBlockText", ""))
        return "ps_script", ({"ScriptBlockText|contains|all": tokens} if tokens else {})
    if source_id == "sysmon_registry":
        target = event.get("TargetObject", "")
        tail = "\\".join(target.split("\\")[-3:]) if target else ""
        return "registry_set", ({"TargetObject|endswith": "\\" + tail} if tail else {})
    if source_id == "sysmon_file":
        name = event.get("TargetFilename", "").rsplit("\\", 1)[-1]
        return "file_event", ({"TargetFilename|endswith": "\\" + name} if name else {})
    return "", {}


def draft(*, technique: str, test_name: str, collected: dict) -> str:
    """Sigma rule text for the best evidence in a run's capture."""
    for source_id in _PREFERENCE:
        for event in collected.get(source_id, {}).get("events", []):
            category, selection = _detection(source_id, event)
            if not category or not selection:
                continue
            doc = {
                "title": f"Draft: {test_name}"[:120],
                "id": str(uuid.uuid4()),
                "status": "experimental",
                "description": (
                    f"Drafted by Tracer from the {SOURCE_BY_ID[source_id].title} event its test "
                    f"'{test_name}' produced. Review and tighten before relying on it."),
                "author": "Tracer (draft)",
                "tags": [f"attack.{technique.lower()}"],
                "logsource": {"product": "windows", "category": category},
                "detection": {"selection": selection, "condition": "selection"},
                "falsepositives": ["Unknown: this draft has only been checked against one capture"],
                "level": "medium",
            }
            return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=1000)
    raise DraftError("Nothing from this test reached a readable log, so there is nothing to write a rule from. "
                     "Turn on a log source first.")
