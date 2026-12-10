# Security

This document covers how DNS-Checker is protected against abuse and how to deploy it safely. It is written for anyone running the app on a server.

## Threat model

DNS-Checker is unusual for a web app. **It opens network connections to hosts chosen by whoever controls the domain being checked.** These include:

- DNS queries to the domain's nameservers and glue addresses;
- SMTP connections on port 25 to its MX hosts;
- an HTTPS request to `mta-sts.<domain>`.

Anyone can register a domain and point those records at any address. The main risks are:

| Risk | Example | Protection |
|---|---|---|
| **Server-side request forgery (SSRF)** | NS, MX or `mta-sts` records pointing at `127.0.0.1`, `10.0.0.0/8` or the cloud metadata service `169.254.169.254` to probe or read internal services | Egress guard (below) |
| **Redirect-based SSRF** | A valid MTA-STS server replies `302 → http://169.254.169.254/latest/meta-data/` | Redirects are never followed; only known policy fields are shown |
| **Resource exhaustion** | SPF include "bombs", hundreds of NS/MX records, KeyTrap-style DNSKEY sets, slow-drip servers | Hard caps and deadlines on all attacker-driven loops |
| **Service flooding** | Many concurrent or rapid checks | Per-client and global rate limits, concurrency cap, bounded memory |
| **Traffic reflection** | Using the checker to send traffic at a third party | Rate limits; SMTP tests can be turned off |
| **Cross-site scripting** | Hostile TXT records rendered in the report | All output escaped; strict CSP with no inline scripts |

## Built-in protections

### Egress guard (`app/netguard.py`)
`is_allowed_target(ip)` allows only globally routable unicast addresses. It rejects:

- loopback, private (RFC 1918), CGNAT, link-local, multicast and other reserved ranges;
- IPv4-mapped IPv6 forms of all of the above;
- the extra ranges in `DNSCHECK_BLOCKED_NETS`, which by default are the cloud metadata ranges.

It is enforced at every outbound connection:

- **DNS:** `DNSClient.query()` refuses forbidden IPs. This covers the delegation walk, nameserver probes, DNSSEC and the apex checks.
- **SMTP:** targets are filtered before connecting, and `probe()` checks again.
- **MTA-STS:**
  - the host name is resolved and its addresses vetted;
  - the connection is made **to the vetted IP**, with TLS SNI and certificate verification for the real host name, so DNS rebinding can't swap in an internal address;
  - redirects are rejected (RFC 8461 §3.3);
  - the content type must be `text/plain`;
  - the body is capped at 64 KiB and the whole fetch at 8 s;
  - only `version`, `mode`, `mx` and `max_age` values are shown in reports.

Nameservers or MX hosts on private addresses are still reported as failures. They are simply never contacted.

### Work caps (`app/limits.py`)

| Limit | Default | Purpose |
|---|---|---|
| `DNSCHECK_MAX_NS` | 13 | Nameservers probed per check |
| `DNSCHECK_MAX_MX` | 10 | MX hosts examined (and at most 3 contacted over SMTP) |
| `DNSCHECK_MAX_SPF_RECORDS` | 20 | SPF records fetched. Evaluation also stops as soon as the RFC 7208 limit of 10 lookups is exceeded |
| `DNSCHECK_MAX_DMARC_RUA` | 5 | External DMARC report destinations verified |
| `DNSCHECK_MAX_DNSSEC_RRS` | 16 | DNSKEY, DS and RRSIG records validated. Zones above this, or with duplicate key tags, are not validated (protects against KeyTrap, CVE-2023-50387) |
| SMTP session deadline | 20 s | Total time per SMTP connection, even if the server trickles bytes |
| Category timeout | 40 s | The report is returned even if a check hangs |

### Request limits (`app/main.py`)

| Setting | Default | Purpose |
|---|---|---|
| `DNSCHECK_RATE_LIMIT` | 10/min | Fresh checks per client. Clients are IPv4 addresses or IPv6 /64 networks |
| `DNSCHECK_GLOBAL_RATE` | 60/min | Fresh checks across all clients |
| `DNSCHECK_MAX_CONCURRENT` | 4 | Checks running at once. Extra requests wait 5 s, then get **503** |
| `DNSCHECK_CACHE_TTL` | 300 s | Report cache lifetime. Cached answers are not rate-limited |
| `DNSCHECK_CACHE_MAX` | 500 | Cached reports kept (least recently used are evicted) |
| `DNSCHECK_MAX_CLIENTS` | 10000 | Rate-limit entries kept (least recently used are evicted) |

These limits are kept in memory per process. If you run several workers, each has its own limits; add limits at the reverse proxy as well.

### HTTP hardening
- Every response carries these headers:
  - `Content-Security-Policy`, which allows no inline scripts or styles and forbids framing;
  - `X-Content-Type-Options: nosniff`;
  - `X-Frame-Options: DENY`;
  - `Referrer-Policy: no-referrer`;
  - `Permissions-Policy`;
  - `Cross-Origin-Opener-Policy`.
- API responses are `Cache-Control: no-store`.
- Set `DNSCHECK_HSTS=1` to send HSTS (only when served over HTTPS).
- The interactive API docs (`/docs`, `/redoc`, `/openapi.json`) are **off** unless `DNSCHECK_DOCS=1`.
- Internal errors are logged on the server. Users only see a generic message.

### Operator switches

| Setting | Default | Effect |
|---|---|---|
| `DNSCHECK_SMTP_TESTS` | on | Set to `0` to skip all live port-25 tests (useful if your host forbids outbound SMTP) |
| `DNSCHECK_RELAY_TEST` | on | Set to `0` to skip the open-relay test, which sends `MAIL FROM`/`RCPT TO` (never `DATA`) to third-party servers |
| `DNSCHECK_BLOCKED_NETS` | metadata ranges | Comma-separated CIDRs to block **in addition to** all non-public ranges |

## Deployment checklist

1. **Don't use `--reload` in production.** Run, for example:
   ```bash
   DNSCHECK_HSTS=1 uvicorn app.main:app --host 127.0.0.1 --port 8000 \
     --proxy-headers --forwarded-allow-ips=127.0.0.1 --workers 2
   ```
2. **Put it behind a TLS reverse proxy** such as nginx or Caddy. Pass the real client IP, and list *only* the proxy in `--forwarded-allow-ips`. Without that, every user shares the proxy's rate-limit bucket. If you trust all forwarded headers instead, clients can spoof their IP.
3. **Add rate limits at the proxy** too, for example nginx `limit_req` on `/api/`.
4. **Run as an unprivileged user**, ideally in a container with a read-only file system. The app needs no write access.
5. **Add an egress firewall** as a second layer behind the code guard. Block outbound traffic to RFC 1918, `127.0.0.0/8`, `169.254.0.0/16`, `100.64.0.0/10`, `fc00::/7`, `fe80::/10` and your cloud's metadata endpoint. If your cloud supports it, require IMDSv2 or a metadata hop limit of 1.
6. **Check that your hosting provider allows outbound port 25**, or set `DNSCHECK_SMTP_TESTS=0`. Open-relay testing can attract abuse complaints if the checker is heavily used.
7. **Keep dependencies patched.** Pin exact versions (for example with `pip-compile`) and run `pip-audit -r requirements.txt` in CI.
8. Monitor the `dnschecker` logger for `check … failed` and `checks timed out` messages.

### Render

[render.yaml](render.yaml) starts uvicorn with `--forwarded-allow-ips='*'`. That trusts every `X-Forwarded-For` header, which is acceptable only because Render's proxy is the sole way to reach the service and terminates TLS. Don't copy this flag to a server that is reachable directly. Even if a client managed to spoof its IP, the global rate limit and the concurrency cap still apply. Render doesn't provide an egress firewall on the free plan, so the code guard (`netguard`) is the only SSRF protection there.

## Tests

`tests/test_security.py` contains offline regression tests for each protection above:

- egress refusal;
- the MTA-STS redirect, size cap and field filtering;
- the SPF include bomb, the DMARC cap and the KeyTrap guard;
- security headers and the docs switch;
- bounded state, IPv6 bucketing and the global rate limit;
- the 503 when the server is busy;
- generic error messages.

Run them with `pytest -q`.

## Reporting a vulnerability

Please report security problems privately to the repository owner through GitHub's **Security → Report a vulnerability** feature (private advisories), not through a public issue. Include the steps to reproduce and the affected version or commit.
