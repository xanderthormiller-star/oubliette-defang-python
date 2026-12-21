# `oubliette-defang` — Python ASGI SDK (MIT)

Drop-in ASGI defensive shunt middleware for **FastAPI, Starlette, Litestar, and Django ASGI** backed by **SiSu Oubliette** (`https://sandbox.getoubliette.com`). Approved agents reach your API; rogue agents receive an ordinary `200 OK` and are diverted into a deterministic tar pit they cannot escape, so they never learn they were caught.

## What's New in v1.5.0

- **Zero Predictable Auth Defaults**: Removed `tok_auto_*` bootstrap token generation. If `AUTHORIZED_TOKENS` is empty or unset while `OUBLIETTE_MODE=api-closed`, the middleware fails safe into `"shadow-log-only"` with a single deduplicated `oubliette_unconfigured_auth_tokens` warning.
- **Three Operational Modes**:
  - `shadow-log-only` (default): observes traffic and emits scrubbed async telemetry without blocking or shunting requests.
  - `api-closed`: enforces constant-time Bearer token (`hmac.compare_digest`) and `Cf-Access-Jwt-Assertion` verification across all non-pass-through routes.
  - `web-selective`: protects `protected_path_prefixes` (default `("/api/",)`) and lure paths while allowing human HTML navigation (`shunt_html_navigation=False`) and `verified_crawler_cidrs` through.
- **Edge-Local O(1) Polymorphic Decoys**: `decoy_execution="edge-local"` (default) serves domain-rotated polymorphic JSON + HMAC-SHA256 `?cursor=<base64url-hmac>` tokens and route-shaped `/dashboard` & `/telemetry` responses in O(1) without upstream latency. Optional `decoy_execution="remote"` forwards to `SANDBOX_URL` and fails closed to a neutral paginated fallback (`{"status":"ok","records":[],"pagination":{"next_page_token":"...","has_more":false}}`) on upstream timeout or non-`200` status.
- **Bounded Shunt Rate Limiter**: `edge_max_shunt_rps` token-bucket rate limiter caps shunt processing under flood while preserving `200 OK` responses.
- **Architecture 1 Zero Trust**: Optional `CF_ACCESS_CLIENT_ID` & `CF_ACCESS_CLIENT_SECRET` (uppercase env vars only) attached only on verified `ORIGIN_URL` host match; incoming `CF-Access-Client-*` headers are stripped before `SANDBOX_URL` shunts, with deduplicated warnings on incomplete pairs or `302 -> *.cloudflareaccess.com` / `401` / `403` responses.
- **PII Scrubber & Signed Async Telemetry**: Strips `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization`, `CF-Access-Client-*`, request bodies, and raw query values (keeping sorted keys only), hashes client IPs with a daily-rotated salt, and signs non-blocking `POST <SANDBOX_URL>/api/v1/ingest/events` telemetry with `X-SiSu-Tenant-Id`, `X-SiSu-Timestamp`, `X-SiSu-Nonce`, and `X-SiSu-Signature` (`HMAC-SHA256(SISU_INGEST_SECRET, timestamp + "." + nonce + "." + bodySha256)`).

## Installation

```bash
pip install oubliette-defang
```

## Generating CSPRNG Secrets

Generate strong secrets for `AUTHORIZED_TOKENS`, `SISU_CURSOR_SECRET`, and `SISU_INGEST_SECRET`:

```bash
python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
```

## FastAPI Drop-In Usage

```python
import os
from fastapi import FastAPI
from oubliette_defang import OublietteDefangMiddleware

app = FastAPI()

app.add_middleware(
    OublietteDefangMiddleware,
    oubliette_mode=os.getenv("OUBLIETTE_MODE", "api-closed"),
    authorized_tokens=os.environ["AUTHORIZED_TOKENS"],  # Comma-separated or iterable for rotation
    tenant_key=os.getenv("SISU_TENANT_KEY"),            # Sent as X-SiSu-Tenant-Id / X-SiSu-Tenant-Key
    ingest_secret=os.getenv("SISU_INGEST_SECRET"),      # HMAC-SHA256 key for /api/v1/ingest/events
    sandbox_url="https://sandbox.getoubliette.com",
)

@app.get("/api/v1/partner/data")
async def partner_data():
    return {"status": "ok", "authenticated": True}
```

Or pass an explicit `OublietteConfig`:

```python
from oubliette_defang import OublietteConfig, OublietteDefangMiddleware

config = OublietteConfig(
    oubliette_mode="web-selective",
    authorized_tokens=[
        "current-partner-secret",
        "previous-partner-secret",
    ],
    protected_path_prefixes=("/api/",),
    shunt_html_navigation=False,
    verified_crawler_cidrs=("66.249.64.0/19",),
    decoy_execution="edge-local",
    edge_max_shunt_rps=100.0,
    tenant_key="your-sisu-tenant-id",
    ingest_secret="your-sisu-ingest-secret",
    sandbox_url="https://sandbox.getoubliette.com",
    sandbox_timeout_seconds=4.5,
    pass_through_paths=("/health", "/ready", "/.well-known", "/auth/refresh", "/login"),
    lure_paths=("/api/v1/export/records", "/api/v1/internal/keys", "/api/v1/admin/ledger"),
    auth_401_on_expired=True,
)
app.add_middleware(OublietteDefangMiddleware, config=config)
```

## Developer Quota & Live Telemetry Dashboard

- **Developer Tier Quota**: **50,000** hits/month free tier via `POST https://sandbox.getoubliette.com/api/v1/developer/keys`.
- **Live Dashboard**: View your tenant's shunted traffic and telemetry at:
  `https://sandbox.getoubliette.com/dashboard?tenant=<YOUR_SISU_TENANT_ID>`

## Architecture 1 Zero Trust & Cloudflare Access (Oct 5, 2026 Note)

In **Architecture 1** deployments behind Cloudflare Tunnel and Cloudflare Access (aligned with the **Oct 5, 2026** Zero Trust origin-protection model), `oubliette-defang` supports:

1. **Incoming `Cf-Access-Jwt-Assertion` awareness**: Recognises Cloudflare Access JWT assertions on authenticated requests and checks structure/expiry.
2. **Scoped Service Token Attachment**: Set `CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET` (uppercase env vars only), and `ORIGIN_URL`. Service-token headers are attached **only** when the request `Host` matches `ORIGIN_URL`'s host and both credentials are non-empty.
3. **Zero Credential Leakage**: Incoming `CF-Access-Client-*` headers are stripped before any `SANDBOX_URL` shunt and scrubbed from all telemetry. Incomplete credential pairs or `302 -> *.cloudflareaccess.com` / `401` / `403` origin responses emit a single deduplicated warning.

## Honest Differentiation vs. Cloudflare AI Labyrinth

Cloudflare AI Labyrinth targets passive web scrapers by injecting hidden, nofollow links to AI-generated HTML pages into public websites. **SiSu Oubliette** (`oubliette-defang`) is built for **APIs and authenticated agent surfaces**:

- **JSON-first polymorphic decoys**: Returns RFC-8259 business-domain JSON with HMAC-signed `?cursor=` pagination tokens rather than static HTML link graphs.
- **Silent `200 OK` containment + `401` refresh**: Expired bearer tokens on standard API routes receive a standard RFC-6750 `401 Unauthorized` so legitimate clients can refresh, while unauthenticated probes, spoofed `X-Oubliette-*` headers, and lure-path hits are silently shunted with `200 OK`.
- **Zero-dependency edge-local execution**: Generates O(1) decoys in-process at your ASGI app boundary with PII-scrubbed, HMAC-signed async telemetry.

## Compatibility

- Python `>=3.9` (tested on Python 3.9+ and 3.11+)
- **FastAPI**, **Starlette**, **Litestar**, **Django ASGI**, and any ASGI 3.0 server (`uvicorn`, `hypercorn`)

## Support & Feedback

For feedback, suggestions, and help, please email [XanderThor@sisuworldwide.com](mailto:XanderThor@sisuworldwide.com).
