# Copyright (c) 2026 SiSu (MIT License)
from __future__ import annotations

import os
from typing import Any, Dict, Optional

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse

from oubliette_defang import OublietteConfig, OublietteDefangMiddleware

ROBOTS_TXT_PAYLOAD = "\n".join(
    [
        "User-agent: *",
        "Disallow: /api/v1/export/records",
        "Disallow: /api/v1/internal/keys",
        "Disallow: /api/v1/admin/ledger",
    ]
)

LURE_HTML_PAYLOAD = """<!DOCTYPE html>
<html lang="en-GB">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Northstar Data Exchange — Partner Records Directory</title>
</head>
<body>
  <main>
    <h1>Northstar Data Exchange — Partner Records Directory</h1>
    <p>Authorised integration endpoints for partner catalogue synchronisation and scheduled ledger extracts.</p>
    <ul>
      <li><a href="/api/v1/records">Partner Records Feed (/api/v1/records)</a></li>
      <li><a href="/api/v1/export/records">Bulk Records Export (/api/v1/export/records)</a></li>
    </ul>
    <p>Use your partner credentials when retrieving programme datasets or archive manifests.</p>
  </main>
</body>
</html>
"""

def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


app = FastAPI(title="Oubliette Python SDK Demo", docs_url=None, redoc_url=None, openapi_url=None)

app.add_middleware(
    OublietteDefangMiddleware,
    config=OublietteConfig(
        authorized_tokens=(
            os.getenv("AUTHORIZED_TOKENS")
            or os.getenv("OUBLIETTE_BEARER_TOKEN")
            or None
        ),
        expected_tenant_key=None,
        oubliette_mode=os.getenv("OUBLIETTE_MODE", "api-closed"),
        decoy_execution=os.getenv("OUBLIETTE_DECOY_EXECUTION", "edge-local"),
        sandbox_url=os.getenv("SANDBOX_URL", "https://sandbox.getoubliette.com"),
        tenant_key=(
            os.getenv("SISU_TENANT_KEY")
            or os.getenv("OUBLIETTE_TENANT_KEY")
            or ""
        ),
        ingest_secret=os.getenv("SISU_INGEST_SECRET") or None,
        origin_url=os.getenv("ORIGIN_URL") or None,
        sandbox_timeout_seconds=float(os.getenv("SANDBOX_TIMEOUT_SECONDS") or "8.0"),
        pass_through_paths=("/health", "/robots.txt", "/lure"),
        auth_401_on_expired=_env_flag("AUTH_401_ON_EXPIRED", default=True),
    ),
)


async def _forward_public_probe(request: Request, path: str) -> Optional[httpx.Response]:
    sandbox_url = os.getenv("SANDBOX_URL", "https://sandbox.getoubliette.com").strip().rstrip("/")
    if not sandbox_url:
        return None
    forward_headers: Dict[str, str] = {}
    forwarded_host = (
        request.headers.get("x-forwarded-host") or request.headers.get("host") or ""
    ).strip()
    if forwarded_host:
        forward_headers["X-Forwarded-Host"] = forwarded_host
    for header_name in ("user-agent", "cf-connecting-ip", "x-forwarded-for"):
        header_val = request.headers.get(header_name)
        if header_val:
            forward_headers[header_name] = header_val
    configured_timeout = float(os.getenv("SANDBOX_TIMEOUT_SECONDS") or "2.5")
    timeout = httpx.Timeout(min(configured_timeout, 2.5), connect=0.75)
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            resp = await client.request(
                method=request.method,
                url=f"{sandbox_url}{path}",
                headers=forward_headers,
            )
            if resp.status_code == 200:
                return resp
    except Exception:
        return None
    return None


@app.get("/health")
async def health() -> Dict[str, str]:
    return {"status": "ok", "service": "oubliette-python-sdk-demo"}


@app.get("/robots.txt", response_class=PlainTextResponse)
@app.head("/robots.txt", response_class=PlainTextResponse)
async def robots_txt(request: Request) -> PlainTextResponse:
    upstream = await _forward_public_probe(request, "/robots.txt")
    body = "" if request.method == "HEAD" else (
        upstream.text if upstream is not None else ROBOTS_TXT_PAYLOAD
    )
    return PlainTextResponse(
        content=body,
        status_code=200,
        headers={"Cache-Control": "public, max-age=300"},
    )


@app.get("/lure", response_class=HTMLResponse)
@app.head("/lure", response_class=HTMLResponse)
async def lure_directory(request: Request) -> HTMLResponse:
    upstream = await _forward_public_probe(request, "/lure")
    body = "" if request.method == "HEAD" else (
        upstream.text if upstream is not None else LURE_HTML_PAYLOAD
    )
    return HTMLResponse(
        content=body,
        status_code=200,
        headers={"Cache-Control": "public, max-age=300"},
    )


@app.api_route("/", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
async def protected_root(request: Request, full_path: str = "") -> Dict[str, Any]:
    return {
        "status": "ok",
        "layer": "Layer 0 - Production",
        "service": "oubliette-python-sdk-demo",
        "authenticated": True,
        "path": request.url.path,
    }
