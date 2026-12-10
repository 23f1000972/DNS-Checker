"""FastAPI entry point: `uvicorn app.main:app`.

Security-relevant behaviour (see SECURITY.md):
* bounded in-memory cache and rate-limit state (LRU eviction);
* per-client and global rate limits on fresh (uncached) checks;
* a global cap on concurrent checks (503 when saturated);
* strict security headers, including a CSP without inline scripts;
* API docs only when DNSCHECK_DOCS=1.
"""
from __future__ import annotations

import asyncio
import ipaddress
import threading
import time
from collections import OrderedDict, deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import limits
from .checks import run_checks
from .validation import InvalidDomain, normalize_domain

BASE = Path(__file__).parent

app = FastAPI(
    title="DNS Checker", version="1.0.0",
    description="DNS and mail server health reports with actionable recommendations.",
    docs_url="/docs" if limits.DOCS else None,
    redoc_url="/redoc" if limits.DOCS else None,
    openapi_url="/openapi.json" if limits.DOCS else None,
)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    h = response.headers
    h.setdefault("Content-Security-Policy", CSP)
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "no-referrer")
    h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
    h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if request.url.path.startswith("/api/"):
        h["Cache-Control"] = "no-store"
    if limits.HSTS:
        h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


# ------------------------------------------------------------ bounded state
_cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()
_hits: OrderedDict[str, deque] = OrderedDict()
_global_hits: deque = deque()
_lock = threading.Lock()
_slots: asyncio.Semaphore | None = None


def _get_slots() -> asyncio.Semaphore:
    global _slots
    if _slots is None:
        _slots = asyncio.Semaphore(limits.MAX_CONCURRENT)
    return _slots


def client_key(host: str | None) -> str:
    """Rate-limit bucket for a client: the IPv4 address, or the IPv6 /64 (one end-user site)."""
    if not host:
        return "unknown"
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return host
    if addr.version == 4:
        return str(addr)
    if addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return str(ipaddress.ip_network(f"{addr}/64", strict=False))


def _rate_limited(key: str) -> str | None:
    now = time.monotonic()
    with _lock:
        while _global_hits and now - _global_hits[0] > 60:
            _global_hits.popleft()
        if len(_global_hits) >= limits.GLOBAL_RATE:
            return "The service is busy – please try again in a minute."
        q = _hits.get(key)
        if q is None:
            q = _hits[key] = deque()
            while len(_hits) > limits.MAX_CLIENTS_TRACKED:
                _hits.popitem(last=False)
        _hits.move_to_end(key)
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= limits.RATE_LIMIT:
            return "Too many checks – please wait a minute and try again."
        q.append(now)
        _global_hits.append(now)
        return None


def _cache_get(name: str, now: float) -> dict | None:
    with _lock:
        hit = _cache.get(name)
        if hit and now - hit[0] < limits.CACHE_TTL:
            _cache.move_to_end(name)
            return hit[1]
        return None


def _cache_put(names: set[str], now: float, report: dict) -> None:
    with _lock:
        for n in names:
            _cache[n] = (now, report)
            _cache.move_to_end(n)
        for k in [k for k, (t, _) in _cache.items() if now - t > limits.CACHE_TTL]:
            del _cache[k]
        while len(_cache) > limits.CACHE_MAX:
            _cache.popitem(last=False)


# ------------------------------------------------------------------ routes
@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(request, "index.html", {"domain": ""})


@app.get("/report/{domain}", response_class=HTMLResponse)
def report_page(request: Request, domain: str):
    return templates.TemplateResponse(request, "index.html", {"domain": domain[:300]})


@app.get("/api/check")
async def api_check(request: Request, domain: str = Query(..., max_length=300), refresh: bool = False):
    try:
        name = normalize_domain(domain)
    except InvalidDomain as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    now = time.monotonic()
    if not refresh:
        cached = _cache_get(name, now)
        if cached is not None:
            return {**cached, "cached": True}

    reason = _rate_limited(client_key(request.client.host if request.client else None))
    if reason:
        raise HTTPException(status_code=429, detail=reason, headers={"Retry-After": "60"})

    slots = _get_slots()
    try:
        await asyncio.wait_for(slots.acquire(), timeout=limits.QUEUE_WAIT)
    except (asyncio.TimeoutError, TimeoutError):
        raise HTTPException(status_code=503, detail="The server is busy running other checks – please retry shortly.",
                            headers={"Retry-After": "10"})
    try:
        report = await run_in_threadpool(run_checks, name)
    finally:
        slots.release()

    _cache_put({name, report["domain"]}, now, report)
    return {**report, "cached": False}


@app.get("/healthz")
def healthz():
    return {"ok": True}
