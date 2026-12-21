"""Score one run: which rules could have seen it, and which did.

Rules are Sigma, run by FireWatch's engine, so a rule that passes here is the
same rule FireWatch would test. Tracer adds the one thing that engine does not
do: it uses each rule's `logsource` to decide which captured log the rule is
allowed to look at, and whether that log was there to look at.

Per rule, for one run:

    fired     the rule matched an event the test caused
    silent    its log arrived, with events from the test, and it did not match
    blind     its log could be read but held nothing from the test
    no_log    its log is missing or unreadable here
    skipped   the rule is not about Windows logs Tracer collects

The run's verdict follows from the rules written for that technique:

    detected  at least one of them fired
    missed    telemetry from the test arrived, and none of them fired
    blind     nothing from the test arrived in any log
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from firewatch.sigma import Rule, SigmaError, evaluate, parse_rule

from .collect import SOURCES

BUILTIN_RULES = Path(__file__).parent / "rules"
MAX_RULE_BYTES = 32_000
MAX_RULES = 2_000

__all__ = ["LoadedRule", "SigmaError", "load_rules", "parse", "score_run", "sources_for"]


@dataclass(frozen=True)
class LoadedRule:
    rule: Rule
    text: str
    origin: str        # "starter" | "yours"
    filename: str

    @property
    def key(self) -> str:
        return self.rule.rule_id or self.filename

    def view(self) -> dict:
        return {
            "key": self.key, "title": self.rule.title, "level": self.rule.level,
            "techniques": list(self.rule.techniques), "logsource": dict(self.rule.logsource),
            "origin": self.origin, "filename": self.filename,
        }


def parse(text: str) -> Rule:
    if len(text.encode("utf-8")) > MAX_RULE_BYTES:
        raise SigmaError("the rule is too large")
    return parse_rule(text)


def load_rules(*folders: tuple[Path, str]) -> tuple[list[LoadedRule], list[str]]:
    """Rules from each `(folder, origin)`, plus the files that would not parse."""
    rules: list[LoadedRule] = []
    problems: list[str] = []
    seen: set[str] = set()
    for folder, origin in folders:
        if not folder.is_dir():
            continue
        for path in sorted(folder.glob("*.y*ml")):
            if len(rules) >= MAX_RULES:
                problems.append("too many rules; the rest were not loaded")
                return rules, problems
            try:
                text = path.read_text(encoding="utf-8")
                loaded = LoadedRule(parse(text), text, origin, path.name)
            except (SigmaError, OSError, UnicodeDecodeError) as exc:
                problems.append(f"{path.name}: {exc}")
                continue
            if loaded.key in seen:
                continue
            seen.add(loaded.key)
            rules.append(loaded)
    return rules, problems


def sources_for(rule: Rule) -> list[str]:
    """The collected logs a rule's `logsource` lets it read."""
    logsource = {k: str(v).lower() for k, v in (rule.logsource or {}).items()}
    if logsource.get("product", "windows") != "windows":
        return []
    category, service = logsource.get("category"), logsource.get("service")
    if category:
        return [s.id for s in SOURCES if category in s.categories]
    if service:
        return [s.id for s in SOURCES if service in s.services]
    return [s.id for s in SOURCES]


def _fires(rule: Rule, events: list[dict]) -> list[dict]:
    hits = []
    for event in events:
        fields = {k: v for k, v in event.items() if not k.startswith("_")}
        try:
            fired, _ = evaluate(rule, fields)
        except SigmaError:
            fired = False
        if fired:
            hits.append(event)
    return hits


def score_rule(loaded: LoadedRule, collected: dict) -> dict:
    """One rule against one run's collected logs."""
    allowed = sources_for(loaded.rule)
    result = {**loaded.view(), "sources": allowed, "state": "skipped", "matched": 0,
              "example": None, "background_matches": 0}
    if not allowed:
        return result
    readable = [s for s in allowed if collected.get(s, {}).get("status") == "ok"]
    if not readable:
        result["state"] = "no_log"
        return result
    events = [e for s in readable for e in collected[s]["events"]]
    hits = _fires(loaded.rule, events)
    background = [e for s in readable for e in collected[s].get("background", [])]
    result["background_matches"] = len(_fires(loaded.rule, background))
    if hits:
        result.update(state="fired", matched=len(hits), example=hits[0])
    else:
        result["state"] = "silent" if events else "blind"
    return result


def score_run(technique: str, collected: dict, rules: list[LoadedRule]) -> dict:
    """The verdict for a run, with the reasoning a person needs to act on it."""
    scored = [score_rule(rule, collected) for rule in rules]
    for_technique = [r for r in scored if technique in r["techniques"]]
    arrived = sum(len(entry["events"]) for entry in collected.values())
    if any(r["state"] == "fired" for r in for_technique):
        verdict = "detected"
        why = "A rule written for this technique fired on what the test did."
    elif arrived:
        verdict = "missed"
        if not for_technique:
            why = "The logs recorded the test, but no rule is written for this technique."
        elif any(r["state"] == "silent" for r in for_technique):
            why = "The logs recorded the test and a rule for this technique read them, but it did not match."
        else:
            why = ("The logs recorded the test, but every rule for this technique reads a log "
                   "that is missing here or held nothing from the test.")
    else:
        verdict = "blind"
        why = "The test ran, but nothing it did reached a log Tracer can read. No rule could have caught it."
    return {
        "verdict": verdict,
        "why": why,
        "events": arrived,
        "rules": for_technique,
        "other_fired": [r for r in scored if r["state"] == "fired" and technique not in r["techniques"]],
    }
