# Security

## Reporting a vulnerability

Please report security problems privately through GitHub's "Report a
vulnerability" button on this repository rather than in a public issue.

## What Tracer is

Tracer is a local tool for detection engineers. Unlike the rest of the suite,
it can start processes on the machine it runs on: that is its job. The baseline
below is about keeping that ability in the hands of the person at the keyboard.

## Security baseline

| Area | Baseline |
| --- | --- |
| Running tests | Off by default. `TRACER_RUN=1` turns it on, and is ignored unless Tracer is bound to loopback. The run route also needs an explicit `confirm`, and is rate limited separately. |
| Imported tests | Tests from an Atomic Red Team checkout are someone else's commands. They are listed but refused unless `TRACER_ALLOW_IMPORTED=1`. An imported test cannot replace a built-in one with the same id. |
| Elevation | Tracer never elevates. A test that needs an administrator is refused unless Tracer was itself started as one. |
| Cleanup | A test's cleanup command runs even when the test fails, times out or cannot start. |
| One at a time | Tests run singly, so one test's log window cannot overlap another's. |
| Reading logs | The log reader is a fixed script. Only timestamps Tracer formats itself are placed in it. It reads and prints; it never writes, deletes or fetches. |
| Captured text | Command lines captured from logs are treated as hostile. The page writes them with `textContent` only; a test forbids `innerHTML` and its relatives. Drafted rules are produced by a YAML writer, never by pasting text together. |
| Rule files | A saved rule is parsed first, and its file name is derived from the title with everything but letters, digits and dashes removed. |
| Network exposure | Binds to 127.0.0.1. Any other bind needs an access token of 24+ characters and TLS (or an explicit override). |
| Browser-borne attacks | Requests with an unknown `Host` are refused (DNS rebinding). State-changing requests from another origin, or not sent as JSON, are refused, so another site cannot start a test through your browser. |
| Response headers | Strict Content-Security-Policy with no inline script or style, no framing, `nosniff`, and `no-store` on the API. |
| Untrusted input | Request bodies are capped. Test files and rule files are size-limited and loaded with a safe YAML loader. |
| Dependencies | FastAPI, Uvicorn, PyYAML, and FireWatch's Sigma engine pinned to a commit. |
