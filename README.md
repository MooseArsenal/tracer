# Tracer

A detection proof ledger for Windows. For each ATT&CK technique it answers one
question with evidence: **if this happened here, would we catch it?**

Tracer runs a small, real test on a lab machine, reads back what Windows
logged, scores your Sigma rules against exactly those events, and records the
result. Most tools stop at "the rule did not fire". Tracer separates the two
reasons that happens, because they need different fixes:

| What Tracer reports | What it means | What to do |
| --- | --- | --- |
| **Detected** | A rule written for the technique fired on what the test did. | Nothing. Run it again later to make sure it still does. |
| **Missed** | The logs recorded the test, and no rule for the technique fired. | Write or fix a rule. Tracer drafts one from the recorded event. |
| **No logs** | The test ran, and nothing it did reached a log Tracer can read. | Turn on a log source. No rule could have caught it. |

It runs on one machine. There is no SIEM, no cloud lab and no agent.

![A test is run and missed, a rule is drafted from the recorded event, and the same capture is then detected](docs/demo.gif)

![The ledger: each technique with its chain of proof, from planned to rule fired](docs/screenshots/ledger.png)

| | |
|---|---|
| ![A missed run with a drafted Sigma rule that fires on the capture](docs/screenshots/run-missed-draft.png) | ![A run where no log recorded the test, with what to turn on for each log](docs/screenshots/run-no-logs.png) |
| **Missed**: draft a rule from the recorded event and score it at once | **No logs**: each log says whether it is readable, missing or denied |
| ![A detected run, showing which log recorded the test](docs/screenshots/run-detected.png) | ![The ledger in dark mode](docs/screenshots/ledger-dark.png) |
| **Detected**: a rule for the technique fired on what the test did | Light by default, with a dark mode |

The screenshots show real results from the four read-only built-in tests on an
ordinary Windows session with no Sysmon and no administrator rights.

Tracer is part of the MooseArsenal suite: it reads plans exported by Siege
Tower and scores rules with FireWatch's Sigma engine.

## What is in it

- **Eighteen built-in tests**, each harmless and reversible, in Atomic Red
  Team's own file format:

  | Technique | Test | Changes anything? |
  | --- | --- | --- |
  | T1007 | List running services | No |
  | T1012 | Read the machine Run key with `reg` | No |
  | T1016 | List network settings with `ipconfig` | No |
  | T1033 | Ask who the current user is | No |
  | T1049 | List network connections with `netstat` | No |
  | T1057 | List running processes | No |
  | T1059.001 | Start PowerShell with an encoded command that prints one word | No |
  | T1069.001 | List local administrators | No |
  | T1082 | Print system information | No |
  | T1083 | List a system folder | No |
  | T1087.001 | List local accounts | No |
  | T1201 | Read the local password policy | No |
  | T1518.001 | Ask which antivirus is registered | No |
  | T1053.005 | Create a scheduled task, then delete it | Yes, undone in cleanup |
  | T1070.004 | Create a temp file, then delete it | Yes, undone in cleanup |
  | T1140 | Encode and decode a file with `certutil` | Yes, undone in cleanup |
  | T1547.001 | Add a Run key for the current user, then remove it | Yes, undone in cleanup |
  | T1564.001 | Hide a temp file, then remove it | Yes, undone in cleanup |

- **Fifteen starter Sigma rules.** They deliberately do not cover every test:
  a few techniques are left without a rule, so a first run shows all three
  outcomes and gives you a gap to close.
- **Seven log sources**, each reporting whether it is readable, missing or
  denied before any rule is scored: PowerShell engine start (400), PowerShell
  script blocks (4104), Security process creation (4688) and scheduled task
  creation (4698), and Sysmon process creation (1), file creation (11) and
  registry changes (13).

## Run it

Needs Python 3.11 or newer, on Windows.

```
python -m venv .venv
.venv\Scripts\python -m pip install -e .
.venv\Scripts\python -m server
```

Open <http://127.0.0.1:8050>. Started like this, Tracer is **read-only**: it
shows the ledger and will not run anything.

To let it run tests, start it on a lab machine with the switch on:

```
set TRACER_RUN=1
.venv\Scripts\python -m server
```

Use a machine you can afford to change. The built-in tests clean up after
themselves, but they do create a scheduled task, a Run key and two temp files
along the way, and security software may raise an alert, which is the point.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRACER_HOST` | `127.0.0.1` | Bind address |
| `TRACER_PORT` | `8050` | Bind port |
| `TRACER_DATA_DIR` | `./data` | Where the ledger and your rules are kept |
| `TRACER_RUN` | off | Set to `1` to allow tests to run. Loopback binds only |
| `TRACER_ATOMICS` | unset | Path to an Atomic Red Team `atomics` folder, to list its tests |
| `TRACER_ALLOW_IMPORTED` | off | Set to `1` to allow those imported tests to run |
| `TRACER_ACCESS_TOKEN` | unset | Bearer token for `/api`; required off loopback |
| `TRACER_TLS_CERT` / `TRACER_TLS_KEY` | unset | Serve HTTPS |

A new ledger has no results, so every row reads "Not run". **See an example of
the three outcomes**, on the ledger page, shows one detected, one missed and one
no-logs run before you run anything. Those three were written for illustration
on a made-up machine. They are labelled as examples, are never stored, and do
not appear in the ledger or its counts.

## How a run is judged

1. Tracer starts the test and notes the process id and the exact start and end
   times.
2. It runs the test's cleanup command, whether or not the test succeeded.
3. It reads each log source for that window. A source is `readable`,
   `not installed`, `access denied` or `read failed`.
4. It keeps only the events the test caused: those from the process it started
   and that process's children, and those carrying the command line it
   launched. Everything else from the same seconds is kept aside as
   background.
5. Each Sigma rule is scored only against the logs its `logsource` names. A
   process-creation rule is never credited for matching a PowerShell event.
6. A rule counts for a technique only if it is tagged with it
   (`attack.t1059.001`).

The capture is stored whole. When you add or change a rule, the ledger
re-scores the stored capture straight away, so you see the effect without
running the test again.

## Closing a gap

On a **Missed** run, *Draft a rule from what was recorded* builds a Sigma rule
from the captured event. No AI is involved: it takes the program name and the
distinctive parts of the command line, leaves out anything that changes per
run or per user, and scores the draft at once against the test's events and
against the background events from the same window. If it also matches
background activity, Tracer says so.

A draft has been checked against one capture. Treat it as a starting point.

## Catching a detection that stops working

```
.venv\Scripts\python -m tracer run
```

runs every built-in test that may run here, prints the ledger, and exits `1`
if any technique that used to be detected no longer is. Put that in a Windows
scheduled task to find out when a log source goes quiet or a rule is broken by
an edit. `python -m tracer status` prints the ledger without running anything.

## Getting more logs

A normal Windows session can read the two PowerShell logs and nothing else, so
expect **No logs** for tests that do not go through PowerShell until you:

- run Tracer from an administrator session, to read the Security log;
- turn on *Audit Process Creation* and *Include command line in process
  creation events*;
- install Sysmon for process, file and registry events.

Tracer tells you which of these applies, per log, on every run. When a run comes
back **No logs**, it also lists the changes that would fix it, cheapest first,
with the exact `auditpol`, `reg` or Sysmon command to copy. Tracer shows those
commands and never runs them.

## Using Atomic Red Team

Tracer reads Atomic Red Team's `atomics/<technique>/<technique>.yaml` layout
directly. Point `TRACER_ATOMICS` at a checkout to list its Windows tests.
Tests that need a person, or need prerequisites installed, are listed with the
reason and cannot be run. The rest run only with `TRACER_ALLOW_IMPORTED=1`,
because they are commands Tracer did not write. Read a test before you run it.

## Loading a plan

*Load a plan* takes an ATT&CK Navigator layer, such as the one Siege Tower
exports, and marks its techniques as planned. Planned techniques with no test
still appear in the ledger, so a plan's untested techniques are visible.

## What has been verified

Tracer's own claims deserve the same treatment as a detection, so here is what
has been proven on a real machine and what has only been tested against
recorded fakes.

| Part | State |
| --- | --- |
| Running tests and cleaning up afterwards | Verified live for 16 of the 18 built-in tests, on Windows 11 as an ordinary user. The two temp-file tests (T1070.004, T1564.001) have not been run live yet |
| PowerShell engine start (400) and script block (4104) logs | Verified live |
| Scoring, drafting a rule and saving it | Verified live |
| Security log (4688, 4698) | Unit tests only: needs an administrator session |
| Sysmon (1, 11, 13) | Unit tests only: needs Sysmon installed |
| Importing Atomic Red Team tests | Unit tests only, against small sample files |

If you run Tracer elevated or with Sysmon and something is off, please open an
issue.

## Limits

- Windows only. The tests in CI run against a simulated machine.
- One test at a time, on the machine Tracer runs on. There is no remote target.
- A capture is a few seconds of one machine. A rule that passes here has not
  been tested for false positives across a fleet.
- Tests that need prerequisites or elevation Tracer does not have are not run.
- The Sigma features supported are FireWatch's.

## Licence

MIT. Test definitions follow the Atomic Red Team format (MIT, Red Canary); the
built-in tests and rules are written for Tracer.
