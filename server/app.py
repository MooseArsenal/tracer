"""Tracer's HTTP API and static web page.

The API is small on purpose. One route starts a process on this machine
(`POST /api/tests/{guid}/run`); it is off unless TRACER_RUN=1, works only on a
loopback bind, needs an explicit `confirm`, and is rate limited on its own.
Everything else reads the ledger or scores rule text against a stored capture.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from tracer import __version__, examples
from tracer.collect import CollectError
from tracer.content import TECHNIQUE_RE
from tracer.ledger import Busy, Ledger, LedgerError, Settings
from tracer.runner import RunRefused
from tracer.score import MAX_RULE_BYTES, SigmaError

from .__main__ import is_loopback
from .security import (BodyLimitMiddleware, HostCheckMiddleware, RateLimiter,
                       SecurityHeadersMiddleware, token_matches)

_WEB_DIR = Path(__file__).resolve().parent.parent / "web"
_MAX_BODY = 1_048_576          # a Navigator layer can be a few hundred KB
_TOKEN = os.environ.get("TRACER_ACCESS_TOKEN", "")
_HOST = os.environ.get("TRACER_HOST", "127.0.0.1")
_BEHIND_TLS = os.environ.get("TRACER_BEHIND_TLS") == "1" or bool(os.environ.get("TRACER_TLS_CERT"))

_api_limiter = RateLimiter(limit=900, window_seconds=60)
_token_limiter = RateLimiter(limit=20, window_seconds=300)
_run_limiter = RateLimiter(limit=12, window_seconds=60)
_write_limiter = RateLimiter(limit=60, window_seconds=60)

ledger = Ledger(Settings.from_env(run_allowed_here=is_loopback(_HOST)))


def _allowed() -> tuple[set[str], set[str]]:
    port = os.environ.get("TRACER_PORT", "8050")
    names = {"127.0.0.1", "localhost", "[::1]", _HOST}
    hosts = {f"{name}:{port}" for name in names} | {"testserver"}
    public = os.environ.get("TRACER_PUBLIC_HOST", "").strip()
    if public:
        hosts.add(public)
    origins = {f"{scheme}://{host}" for host in hosts for scheme in ("http", "https")}
    return hosts, origins


app = FastAPI(title="Tracer", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(BodyLimitMiddleware, max_bytes=_MAX_BODY)
app.add_middleware(HostCheckMiddleware, allowed_hosts=_allowed()[0], allowed_origins=_allowed()[1])
app.add_middleware(SecurityHeadersMiddleware, hsts=_BEHIND_TLS)   # outermost: on every response


@app.exception_handler(Exception)
async def _unhandled(request: Request, exc: Exception):
    return JSONResponse({"detail": "Internal error"}, status_code=500)


def _client(request: Request) -> str:
    return request.client.host if request.client else "unknown"


async def guard(request: Request) -> None:
    ip = _client(request)
    if _TOKEN and not token_matches(_TOKEN, request.headers.get("authorization")):
        if not _token_limiter.allow(ip):
            raise HTTPException(429, "Too many attempts; wait a few minutes")
        raise HTTPException(401, "Access token required", headers={"WWW-Authenticate": "Bearer"})
    if not _api_limiter.allow(ip):
        raise HTTPException(429, "Too many requests")


async def running(request: Request) -> None:
    if not _run_limiter.allow(_client(request)):
        raise HTTPException(429, "Slow down: too many test runs in a minute")


async def writing(request: Request) -> None:
    if not _write_limiter.allow(_client(request)):
        raise HTTPException(429, "Slow down: too many changes in a minute")


class ConfirmIn(BaseModel):
    confirm: bool = False


class RuleIn(BaseModel):
    rule: str = Field(min_length=1, max_length=MAX_RULE_BYTES)


class PlanIn(BaseModel):
    layer: Any
    source: str = Field(default="imported", max_length=80)


def _id(value: str) -> str:
    if not value.isalnum() or len(value) > 64:
        raise HTTPException(404, "No such run")
    return value


@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__}


@app.get("/api/ledger", dependencies=[Depends(guard)])
def get_ledger():
    return ledger.overview()


@app.get("/api/examples", dependencies=[Depends(guard)])
def get_examples():
    """Recorded runs for a first-time reader. Never part of the ledger."""
    return {"runs": examples.runs()}


@app.get("/api/techniques/{technique}/runs", dependencies=[Depends(guard)])
def technique_runs(technique: str):
    if not TECHNIQUE_RE.match(technique):
        raise HTTPException(404, "No such technique")
    return {"runs": ledger.runs_for(technique)}


@app.get("/api/runs/{run_id}", dependencies=[Depends(guard)])
def get_run(run_id: str):
    try:
        return ledger.run_view(_id(run_id))
    except LedgerError as exc:
        raise HTTPException(404, str(exc)) from None


@app.post("/api/tests/{guid}/run", dependencies=[Depends(guard), Depends(running)])
def run_test(guid: str, body: ConfirmIn):
    if len(guid) > 64:
        raise HTTPException(404, "No such test")
    if not body.confirm:
        raise HTTPException(400, "Confirm that this test should run on this machine.")
    try:
        return ledger.run(guid)
    except RunRefused as exc:
        raise HTTPException(403, str(exc)) from None
    except Busy as exc:
        raise HTTPException(409, str(exc)) from None
    except LedgerError as exc:
        raise HTTPException(404, str(exc)) from None
    except CollectError as exc:
        raise HTTPException(502, f"The test ran, but its logs could not be read: {exc}") from None
    except OSError:
        raise HTTPException(500, "The test could not be started on this machine.") from None


@app.post("/api/runs/{run_id}/draft", dependencies=[Depends(guard), Depends(writing)])
def draft_rule(run_id: str, body: ConfirmIn):
    try:
        return ledger.draft_rule(_id(run_id))
    except LedgerError as exc:
        raise HTTPException(422, str(exc)) from None


@app.post("/api/runs/{run_id}/check", dependencies=[Depends(guard), Depends(writing)])
def check_rule(run_id: str, body: RuleIn):
    try:
        return ledger.check_rule(_id(run_id), body.rule)
    except SigmaError as exc:
        raise HTTPException(422, str(exc)) from None
    except LedgerError as exc:
        raise HTTPException(404, str(exc)) from None


@app.post("/api/rules", dependencies=[Depends(guard), Depends(writing)])
def save_rule(body: RuleIn):
    try:
        return ledger.save_rule(body.rule)
    except SigmaError as exc:
        raise HTTPException(422, str(exc)) from None
    except LedgerError as exc:
        raise HTTPException(409, str(exc)) from None


@app.post("/api/plan", dependencies=[Depends(guard), Depends(writing)])
def set_plan(body: PlanIn):
    try:
        count = ledger.set_plan(Ledger.techniques_in(body.layer), body.source)
    except LedgerError as exc:
        raise HTTPException(422, str(exc)) from None
    return {"planned": count}


@app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"], include_in_schema=False)
def unknown_api(rest: str):
    raise HTTPException(404, "Not found")


app.mount("/", StaticFiles(directory=str(_WEB_DIR), html=True), name="web")
