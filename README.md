# DNS-Checker

Evaluates the health and configuration of DNS and mail servers, generates detailed reports, and provides actionable recommendations for fixing issues and improving configurations, with references to the official documentation of relevant protocols.

Enter a domain and DNS-Checker will:

1. walk the delegation from the root servers;
2. query every authoritative nameserver directly;
3. test the mail servers live on port 25;
4. check the mail-authentication and security records.

Every result is **pass / warning / fail / info** and comes with an explanation. Problems also include a **"How to fix"** recommendation and links to the relevant **RFCs** or official guidance.

## Quick start

```bash
pip install -r requirements.txt
DNSCHECK_DOCS=1 uvicorn app.main:app --reload   # development only – http://localhost:8000
```

- Web UI: `http://localhost:8000/`. Shareable report links have the form `http://localhost:8000/report/example.com`.
- JSON API: `GET /api/check?domain=example.com`. Add `&refresh=true` to bypass the 5-minute cache.
- Interactive API docs: `http://localhost:8000/docs` (only when `DNSCHECK_DOCS=1`)
- **Deploying publicly?** Read [SECURITY.md](SECURITY.md) first: it has the production command, proxy settings and an egress-firewall checklist.

Run the tests:

```bash
pip install -r requirements-dev.txt
pytest
```

Configuration (environment variables):

| Variable | Default | Meaning |
|---|---|---|
| `DNSCHECK_CACHE_TTL` | `300` | Seconds a report is cached per domain |
| `DNSCHECK_RATE_LIMIT` | `10` | Fresh (uncached) checks allowed per client IP per minute |
| `DNSCHECK_GLOBAL_RATE` | `60` | Fresh checks per minute across all clients |
| `DNSCHECK_MAX_CONCURRENT` | `4` | Checks running at once (extra requests get 503) |
| `DNSCHECK_DOCS` | `0` | Set to `1` to serve `/docs` and `/openapi.json` |
| `DNSCHECK_SMTP_TESTS` / `DNSCHECK_RELAY_TEST` | `1` | Set to `0` to turn off live SMTP tests or only the open-relay test |

[SECURITY.md](SECURITY.md) lists every security-related setting.

## Deploy (Render)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/23f1000972/DNS-Checker)

The repo includes a Render Blueprint, [render.yaml](render.yaml). To set it up:

1. In the Render dashboard choose **New → Blueprint**, pick this repository and click **Apply** (or use the button above).
2. Render builds with `pip install -r requirements.txt`, starts uvicorn on `$PORT` and health-checks `/healthz`.
3. Every push to `main` redeploys automatically.

Notes:

- The free plan sleeps when idle, so the first request after a pause is slow.
- Some hosts, including Render's free plan, may block outbound port 25. SMTP checks then show as `info` ("could not connect"), not `fail`. To skip them entirely, set `DNSCHECK_SMTP_TESTS=0` under the service's **Environment** settings.
- Change other `DNSCHECK_*` settings there too; each change triggers a redeploy.

## What is checked

| Category | Checks | Main references |
|---|---|---|
| **Parent** | Domain exists at TLD; NS records at parent; glue for in-bailiwick nameservers; glue matches zone; parent and child NS sets match | RFC 1034 §4.2.1, RFC 2181 |
| **Nameservers** | ≥ 2 nameservers; valid host names; resolvable; not CNAMEs; responding; authoritative (no lame delegation); consistent NS sets; no open recursion; TCP support; public IPs; network diversity; IPv6 | RFC 2182, RFC 2181 §10.3, RFC 5358, RFC 7766 |
| **SOA** | Serial in sync across servers; MNAME; RNAME; serial format; REFRESH / RETRY / EXPIRE / MINIMUM ranges | RFC 1035, RFC 1912 §2.2, RFC 2308, RIPE-203 |
| **MX** | Present / null MX; not IPs or CNAMEs; resolvable; public IPs; duplicate IPs; forward-confirmed reverse DNS (PTR); IPv6; DANE TLSA | RFC 5321 §5.1, RFC 7505, RFC 7672 |
| **Mail servers** | Port 25 connection; 220 greeting and host name; STARTTLS; TLS certificate validity and expiry; open-relay test (never sends DATA) | RFC 5321, RFC 3207, RFC 2505 |
| **Mail authentication** | SPF (single record, syntax, `all` qualifier, `ptr`, 10-lookup and void-lookup limits, broken includes); DMARC (policy, `sp`, `pct`, `rua` and external report authorisation); DKIM (common selectors, key size); MTA-STS (TXT plus policy fetch, mode, MX coverage); TLS-RPT; BIMI | RFC 7208, RFC 7489, RFC 6376, RFC 8301, RFC 8461, RFC 8460 |
| **DNSSEC & CAA** | DS ↔ DNSKEY match; DNSKEY/SOA signature validation; deprecated algorithms and SHA-1 DS digests; CAA records | RFC 4033–4035, RFC 9364, RFC 8624, RFC 8659 |
| **Web** | Apex and `www` addresses; CNAME at apex; private IPs; IPv6 | RFC 1034 §3.6.2 |

If you enter a host that isn't a zone of its own (for example `www.github.com`), the checker reports on the zone that contains it.

## Project layout

```
app/
  main.py          FastAPI routes, caching, rate limiting
  context.py       collects delegation and per-nameserver data shared by checks
  resolver.py      dnspython wrapper: recursive lookups, direct queries, delegation walk
  references.py    catalogue of RFC / documentation links
  validation.py    domain normalisation (URLs, e-mail addresses, IDN)
  checks/          one module per report category
  templates/, static/   UI (vanilla HTML/CSS/JS, no build step)
tests/             pytest suite using an in-memory fake DNS client
```

## Working on this with AI assistants

See [AGENTS.md](AGENTS.md) for architecture, conventions and how to add checks. `CLAUDE.md`, `GEMINI.md` and `.github/copilot-instructions.md` point to it, so Claude Code, Gemini CLI, GitHub Copilot, Codex and Cursor pick it up automatically.

## Notes

- Results reflect what the server running DNS-Checker can see. Many cloud and residential networks block outbound port 25. In that case the SMTP tests are reported as *info: could not connect* rather than as failures.
- DKIM selectors can't be listed through DNS, so the checker tries a list of common selectors only.
