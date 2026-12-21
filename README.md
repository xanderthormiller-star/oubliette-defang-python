# `oubliette-defang` — Python ASGI SDK (MIT)

Drop-in ASGI defensive shunt middleware for **FastAPI, Starlette, Litestar, and Django ASGI** backed by **SiSu Oubliette** (`https://sandbox.getoubliette.com`). Approved agents reach your API; rogue agents receive an ordinary `200 OK` and are diverted into a deterministic tar pit they cannot escape, so they never learn they were caught.

## What's New in v1.7.0

- **Route-Specific Realism & Neutral Branding**: Removed all hardcoded `"Northstar"` / `"Oubliette"` branding from `/dashboard`, `/telemetry`, and decoy payloads. Configure `decoy_brand_name` (`DECOY_BRAND_NAME`) or let it derive neutrally from the `Host` header (fallback `"API Workspace"`), along with `telemetry_decoy_style` (`TELEMETRY_DECOY_STYLE`: `"status-summary"` default, `"auth-shell"`, `"metrics-stub"`), `decoy_api_version` (`DECOY_API_VERSION`, default `"2026-04-01"`), and `decoy_latency_jitter_ms` (`DECOY_LATENCY_JITTER_MS`, default `"0"`).
- **Differentiated Endpoints**: `/api/v1/records` returns a paginated `object: "list"` envelope with base62 IDs (`rec_...`), non-round amounts, and monotonically descending ISO-8601 UTC timestamps; `/api/v1/export/records` returns an `export_job` manifest and `?part=`/`?cursor=` batch chunks; `/dashboard` renders a minimal SSO shell with deterministic `csrf_token` and `X-Frame-Options: DENY`, `Content-Security-Policy`, and `Referrer-Policy`.
- **Production Headers, Compact Cursors & Provenance Canaries**: Emits `X-Request-Id`, deterministic `ETag`, `Last-Modified`, `Vary: Accept-Encoding, Authorization`, `RateLimit-Limit`/`RateLimit-Remaining`/`RateLimit-Reset`, `X-Content-Type-Options: nosniff`, `Cache-Control`, and `X-Api-Version` while stripping all `X-Oubliette-*` headers on ingress and egress. Compact `base64url` `?cursor=` tokens (`{"p": <page>, "t": <epoch>, "s": <8-byte-hmac-tag>}`) and non-repeating `reference_id`/`external_ref`/`trace_code` canaries verified by `oubliette_defang.canary.verify_canary`.

## What's New in v1.6.0

- **Dual-Horizon Schema Profiles (`schema_profile`)**: Configure `schema_profile` (`generic-api`, `catalog`, `ledger`, `metrics-series`) on `OublietteConfig` or via `OUBLIETTE_SCHEMA_PROFILE`, and forward `X-SiSu-Schema-Profile` when `decoy_execution="remote"`.
- **Fluent Edge-Local Decoys**: Generates schema-valid, low-perplexity JSON records with deterministic cursor-seeded multi-page coherence and zero `NaN`/`Infinity`/`paradox`/`rgp_data_matrix`/`pqc_4096`/`depth=infinite` tokens.
- **Cryptographic Provenance Canaries (`canary_enabled`, `canary_secret`)**: Embeds per-tenant HMAC-SHA256 `acct_ref` and `trace_code` identifiers (analytical false-positive bound `2^-48`) and ships `oubliette_defang.canary.verify_canary(...)` plus the `oubliette-verify-canary` CLI entrypoint.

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

## Canary Verifier CLI (`oubliette-verify-canary`)

Verify whether leaked text, model outputs, or RAG corpora contain your tenant's cryptographic provenance canaries:

```bash
oubliette-verify-canary \
  --tenant-id "<YOUR_SISU_TENANT_ID>" \
  --secret "$SISU_CANARY_SECRET" \
  --file scraped_corpus.jsonl
```

Or in Python:

```python
from oubliette_defang import verify_canary

result = verify_canary(secret="your-canary-secret", tenant_id="your-tenant-id", text=model_output)
# {"matched": True, "matched_canaries": ["acct_0001_..."], "false_positive_bound_str": "2^-48", ...}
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

For any comments, suggestions or help, please email xanderthor@sisuworldwide.com.
