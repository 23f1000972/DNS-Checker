# AGENTS.md — guide for AI coding assistants

This file tells an AI assistant (Claude Code, Codex, Cursor, Copilot, Gemini, …) how this project is built and how to extend it safely. Human-facing docs are in [README.md](README.md).

## What this project is

DNS-Checker is a web app. You enter a domain and it produces a report on the health of the domain's DNS and mail setup. Every finding has:

- a status: `pass`, `warn`, `fail` or `info`;
- an explanation;
- a concrete fix;
- links to the RFC or official documentation it is based on.

**Product rule:** every `warn` or `fail` result must include an actionable `recommendation` and at least one reference. That is the core value of the app, so don't add checks without them.

## Stack

- Python ≥ 3.10, FastAPI and Uvicorn. Dependencies are listed in `requirements.txt`; test dependencies are in `requirements-dev.txt`.
- **dnspython** handles all DNS work. **cryptography** is used for DNSSEC validation and DKIM key sizes.
- SMTP probing uses stdlib `smtplib`/`ssl`. MTA-STS policies are fetched with `urllib`.
- The frontend is one Jinja2 template plus vanilla JS/CSS. There is **no build step**, and no frameworks or CDNs.
- Tests use pytest with an in-memory fake DNS client and need no network.

## Commands

```bash
pip install -r requirements-dev.txt
DNSCHECK_DOCS=1 uvicorn app.main:app --reload --port 8000 # run (UI at /, API at /api/check?domain=…, docs at /docs)
pytest -q                                                 # all tests, offline, < 1 s
python -c "from app.checks import run_checks; import json; print(json.dumps(run_checks('example.com')['summary']))"  # live smoke test
```

Deployment: `render.yaml` is a Render Blueprint, and every push to `main` auto-deploys. If you change the start command, dependencies or Python version, update it too and keep it to one worker, because the cache and rate limits live in process memory.

Always run `pytest -q` after a change. For changes to check logic, also run a live smoke test against a few real domains, e.g. `google.com`, `cloudflare.com`, `ietf.org` and a non-existent domain.

## Architecture: request flow

```
GET /api/check?domain=…              app/main.py
  → normalize_domain()               app/validation.py  (URL/e-mail/IDN → ASCII name; rejects IPs)
  → cache (5 min) / rate limit       app/main.py        (in-memory, per process)
  → run_checks(domain)               app/checks/__init__.py
      → build_context(domain)        app/context.py
          → find_delegation()        app/resolver.py    (iterative walk from the root servers)
          → _probe_nameserver() ×N   app/context.py     (SOA/NS/recursion/TCP queries sent to each NS directly)
      → each category's run(ctx)     app/checks/*.py    (run in parallel threads, 40 s overall timeout)
  → JSON report                      rendered by app/static/app.js
```

### Key modules

| File | Responsibility |
|---|---|
| `app/models.py` | `CheckResult`, `Category` and `Reference` dataclasses, plus the `PASS`/`WARN`/`FAIL`/`INFO` constants |
| `app/references.py` | **The single source of reference links.** Add a key to `_REFS`, then call `refs("key", …)` |
| `app/resolver.py` | `DNSClient`. `lookup()` is a recursive, per-run cached lookup that returns a `Lookup`. `query()` sends a direct query to one server IP and returns a `QueryResult`. Also has `find_delegation()` → `Delegation`, plus `is_public_ip` and `name_text` |
| `app/context.py` | `Context`: the domain, the client, the delegation, and `ns` (a dict of `NSInfo` per nameserver). Shared by every check |
| `app/checks/__init__.py` | The `CATEGORIES` registry, the runner, score/grade, and the recommendations digest |
| `app/checks/parent.py` | Checks on delegation, glue and parent/child NS consistency |
| `app/checks/ns.py` | Nameserver checks: count, lame delegation, open recursion, TCP, diversity, IPv6 |
| `app/checks/soa.py` | SOA serial and timer checks |
| `app/checks/mx.py` | MX records, PTR/FCrDNS and DANE. Also exports `get_mx()` and `is_null_mx()` |
| `app/checks/smtp.py` | Live checks on port 25: greeting, STARTTLS, certificate and open relay |
| `app/checks/mail_auth.py` | SPF, DMARC, DKIM, MTA-STS, TLS-RPT and BIMI |
| `app/checks/security.py` | DNSSEC and CAA |
| `app/checks/www.py` | Addresses for the apex and `www`, and CNAME at the apex |
| `app/main.py` | Routes: `/`, `/report/{domain}`, `/api/check` and `/healthz`. Also security headers, bounded LRU cache, rate limits and the concurrency semaphore |
| `app/netguard.py` | `is_allowed_target(ip)`, the egress guard every outbound connection must pass |
| `app/limits.py` | All caps, deadlines and feature switches, overridable with `DNSCHECK_*` environment variables |
| `app/static/app.js` | Renders the report JSON; contains the theme switcher |
| `app/static/style.css` | CSS custom-property tokens and light/dark themes |

### Report JSON shape (contract between backend and frontend)

```json
{
  "domain": "example.com", "generated_at": "ISO-8601", "duration_ms": 1234, "cached": false,
  "notes": ["…"],
  "summary": {"pass": 0, "warn": 0, "fail": 0, "info": 0, "score": 0, "grade": "A"},
  "recommendations": [{"category", "id", "title", "status", "summary", "recommendation", "references": [{"title", "url"}]}],
  "categories": [{"key", "name", "description", "results": [{"id", "title", "status", "summary", "details": [], "recommendation", "references": []}]}]
}
```

If you change this shape, update `app/static/app.js` and `tests/test_api.py` to match.

## How to add a check

1. Choose the category module in `app/checks/`. To create a new category, add a module with `run(ctx) -> list[CheckResult]` and register it in `CATEGORIES` in `app/checks/__init__.py`.
2. Return `CheckResult(id, title, status, summary, details, recommendation, references)`:
   - `id`: a stable kebab-case string, unique within the report (e.g. `"spf-lookups"`). Tests look results up by `id`.
   - `summary`: one sentence saying what was found.
   - `details`: a list of short strings such as the raw records or IPs involved. They are shown in a monospace font.
   - `recommendation`: required for `warn` and `fail`. Tell the user exactly what to change and where (registrar, zone file, MTA config), with an example value where useful.
   - `references`: `refs("rfcXXXX-topic", …)`. Add any new link to `app/references.py` first, preferring section anchors from `rfc-editor.org`.
3. Choose the status carefully:
   - `fail`: it is broken or violates a MUST.
   - `warn`: it works but is risky or not best practice.
   - `info`: optional or can't be determined.
   - `pass`: OK.

   Results from a network that can't reach the target (e.g. port 25 blocked) must be `info`, never `fail`.
4. DNS access:
   - Use `ctx.client.lookup(name, "TYPE")` for recursive data. It is cached, so calling it repeatedly is cheap.
   - Use `ctx.client.query(name, "TYPE", ip, …)` only when you need a specific server's answer.
   - Read pre-probed nameserver data from `ctx.ns` instead of querying again.
5. Keep checks quick: about 2.5 s per DNS query and 8 s per SMTP connection. For many independent lookups, use a `ThreadPoolExecutor`, as `mx.py` and `mail_auth.py` do.
6. Add an offline test in `tests/` (see below).

A check that raises an exception doesn't crash the report. The runner turns it into an `info` "internal error" result, but fix the root cause rather than relying on that.

## Testing conventions

- Tests must **never hit the network**. `tests/conftest.py` provides:
  - `FakeClient`, a `DNSClient` that answers from a dict `{("name", "TYPE"): ["rdata text", …]}`. Its `query()` always returns "offline".
  - The `make_ctx(records=…, ns=[NSInfo…], parent_ns=[…])` fixture, which builds a `Context`.
  - `good_ns(name, ip, ns_set, soa=None)`, which returns a healthy `NSInfo`. Mutate its fields to simulate faults (`authoritative=False`, `open_recursion=True`, …).
- Example: `ctx = make_ctx({("example.com", "TXT"): ['"v=spf1 -all"']})`. TXT rdata needs inner quotes.
- After calling `client.add()` mid-test, clear `ctx.client._cache` before re-running a check.
- API tests monkeypatch `app.main.run_checks` and clear `app.main._cache`.

## Frontend conventions

- Escape every server-provided string with `esc()` before it goes into `innerHTML`. Report data includes DNS records that attackers control.
- Themes:
  - Light tokens are on `:root`.
  - Dark tokens are defined twice, and the two blocks must stay identical:
    - under `@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) }`;
    - under `:root[data-theme="dark"]`.
  - New colours must be CSS variables defined in both themes.
  - The saved choice lives in `localStorage["theme"]` (`"light"`/`"dark"`; absent means system). An inline script in `index.html` applies it before first paint.
- Must work at a phone width of ~400 px. There is an existing `@media (max-width: 640px)` block, and print styles live in `@media print`.
- Don't add a JS framework or build step unless the user asks.

## Gotchas and non-obvious decisions

- **Delegation walk:** `find_delegation()` queries root → TLD → … with RD=0 and uses IPv4 only, because the host may lack IPv6. A name that isn't a zone cut (e.g. `www.github.com`, a CNAME) returns `zone_cut=False` with a `suggested_zone`. The runner then re-runs on that zone and adds a note.
- **SMTP:** each MX gets *two* connections, one for STARTTLS and the certificate, one for the relay test. Sharing one connection broke Gmail's session state. `s._host = host` is set deliberately so certificate verification and SNI use the MX host name instead of the IP. The relay test sends `MAIL FROM` and `RCPT TO` only, **never `DATA`**. Keep it that way.
- **DNSSEC:** short signature lifetimes (≈1 day on Cloudflare) are normal, so don't flag them. Only invalid or expired signatures fail.
- **PTR on MX hosts** is a `warn`, not a `fail`: inbound-only MX hosts don't strictly need it.
- **DKIM** can't be enumerated. `DKIM_SELECTORS` in `mail_auth.py` is a best-effort probe list, and "not found" is `info`.
- **Scoring** (`_summary`): pass = 1, warn = 0.5, fail = 0, and `info` is excluded. Any `fail` caps the score at 89, which is a B.
- The cache and rate limiter are bounded LRU dictionaries in process memory. They aren't shared across workers and are lost on restart.
- The theme script is the external file `static/theme-init.js`, loaded in `<head>`, because the CSP forbids inline scripts.
- `app/__init__.py` silences a `cryptography` DSA deprecation warning triggered by dnspython imports.
- `LICENSE` is GPL-3.0. Don't add dependencies with incompatible licences.

## Ideas not yet implemented

- Check whether nameservers allow zone transfers (AXFR).
- Group nameservers by ASN (diversity checks currently use /24 only).
- Fetch DMARC policy from the organisational domain when a subdomain is entered.
- Check SMTP over IPv6 (it must also go through `netguard`).
- Look the mail server IPs up on DNS blocklists (DNSBL).
- Compare against previous runs (history).
- Use a shared cache and rate limiter such as Redis for multi-worker deployments.
- Add a Dockerfile and a CI workflow that runs the tests.

## Security rules (must follow)

The records being checked are **attacker-controlled input**, and they decide where this app connects. Read [SECURITY.md](SECURITY.md). In short:

1. **Every new outbound connection must go through `app/netguard.is_allowed_target()`**, whatever the protocol. DNS queries get this automatically via `DNSClient.query()`. For other protocols, resolve the name, vet the IPs, then **connect to the vetted IP**; never let a library re-resolve the name (DNS rebinding). See `_PinnedHTTPSConnection` in `mail_auth.py`.
2. **Never follow HTTP redirects**, and never fetch URLs taken from DNS records except fixed well-known paths.
3. **Every loop over records from the checked domain needs a cap** from `app/limits.py`: NS sets, MX sets, includes, report addresses, keys, signatures. Recursion needs a shared budget, as `spf_lookups` has.
4. **Every network read needs an overall deadline**, not only a per-socket timeout. See `_DeadlineSMTP` and the MTA-STS read loop.
5. **Never copy fetched content verbatim into reports.** Show parsed, known fields, truncated.
6. **Never put exception text in reports.** Log it with the `dnschecker` logger instead.
7. **Frontend:** use `esc()` for every value. Keep the CSP strict: no inline `<script>`, `style=` attributes or `on*=` handlers. Put new JS or CSS in `app/static/`.
8. Add a regression test to `tests/test_security.py` for each new protection or outbound connection.

## Working agreements

- Keep changes small and consistent with the existing style: type hints, `from __future__ import annotations`, and one category per module.
- Update [README.md](README.md) (the "What is checked" table) when you add or change checks, and update this file when the architecture or conventions change.
- Don't commit secrets, and don't put real personal data in tests. Use `example.com` / `example.net` / `.test` and the documentation IP ranges `192.0.2.0/24` and `198.51.100.0/24`.
