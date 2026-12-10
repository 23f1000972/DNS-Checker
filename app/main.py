"""FastAPI entry point: `uvicorn app.main:app`."""
from __future__ import annotations

import os
import threading
import time
from collections import deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .checks import run_checks
from .validation import InvalidDomain, normalize_domain

BASE = Path(__file__).parent
CACHE_TTL = int(os.getenv("DNSCHECK_CACHE_TTL", "300"))
RATE_LIMIT = int(os.getenv("DNSCHECK_RATE_LIMIT", "10"))  # fresh checks per IP per minute

app = FastAPI(title="DNS Checker", version="1.0.0",
              description="DNS and mail server health reports with actionable recommendations.")
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")

_cache: dict[str, tuple[float, dict]] = {}
_hits: dict[str, deque] = {}
_lock = threading.Lock()


def _rate_limited(ip: str) -> bool:
    now = time.monotonic()
    with _lock:
        q = _hits.setdefault(ip, deque())
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return True
        q.append(now)
        return False


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(request, "index.html", {"domain": ""})


@app.get("/report/{domain}", response_class=HTMLResponse)
def report_page(request: Request, domain: str):
    return templates.TemplateResponse(request, "index.html", {"domain": domain})


@app.get("/api/check")
async def api_check(request: Request, domain: str = Query(..., max_length=300), refresh: bool = False):
    try:
        name = normalize_domain(domain)
    except InvalidDomain as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    now = time.monotonic()
    with _lock:
        hit = _cache.get(name)
    if hit and not refresh and now - hit[0] < CACHE_TTL:
        return {**hit[1], "cached": True}

    client_ip = request.client.host if request.client else "unknown"
    if _rate_limited(client_ip):
        raise HTTPException(status_code=429, detail="Too many checks – please wait a minute and try again.")

    report = await run_in_threadpool(run_checks, name)
    with _lock:
        _cache[name] = (now, report)
        if report["domain"] != name:
            _cache[report["domain"]] = (now, report)
        for k in [k for k, (t, _) in _cache.items() if now - t > CACHE_TTL]:
            _cache.pop(k, None)
    return {**report, "cached": False}


@app.get("/healthz")
def healthz():
    return {"ok": True}
