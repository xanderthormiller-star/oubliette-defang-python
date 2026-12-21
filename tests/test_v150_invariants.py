# Copyright (c) 2026 SiSu (MIT License)
from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import time
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

import httpx

from oubliette_defang import (
    DEFAULT_DECOY_EXECUTION,
    DEFAULT_MODE,
    DEFAULT_PROTECTED_PATH_PREFIXES,
    SDK_VERSION,
    OublietteConfig,
    OublietteDefangMiddleware,
    hash_client_ip,
    reset_deduplicated_warnings,
    scrub_telemetry_event,
)


def _make_jwt(payload: Dict[str, Any]) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode("ascii")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"{header}.{body}.c2lnbmF0dXJl"


def _build_app(
    status: int = 200,
    extra_resp_headers: Optional[List[Tuple[bytes, bytes]]] = None,
) -> Tuple[Any, List[Dict[str, Any]]]:
    calls: List[Dict[str, Any]] = []

    async def app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
        _ = receive
        req_headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers", [])
        }
        calls.append({"path": scope.get("path"), "headers": req_headers})
        resp_headers: List[Tuple[bytes, bytes]] = [
            (b"content-type", b"application/json"),
            (b"x-oubliette-internal", b"must-strip"),
        ]
        if extra_resp_headers:
            resp_headers.extend(extra_resp_headers)
        body = json.dumps({"status": "ok", "path": scope.get("path")}).encode("utf-8")
        await send({"type": "http.response.start", "status": status, "headers": resp_headers})
        await send({"type": "http.response.body", "body": body, "more_body": False})

    return app, calls


def _call_mw(
    mw: Any,
    method: str,
    path: str,
    headers: Optional[Dict[str, str]] = None,
    body: bytes = b"",
    client: Tuple[str, int] = ("198.51.100.42", 12345),
) -> httpx.Response:
    async def _run() -> httpx.Response:
        transport = httpx.ASGITransport(app=mw, client=client)
        async with httpx.AsyncClient(transport=transport, base_url="http://api.example.com") as ac:
            return await ac.request(method, path, headers=headers or {}, content=body)

    return asyncio.run(_run())


def test_zero_predictable_auth_defaults_and_api_closed_fail_safe(caplog: Any) -> None:
    reset_deduplicated_warnings()
    with patch.dict(
        "os.environ",
        {
            "AUTHORIZED_TOKENS": "",
            "AUTHORIZED_TOKEN": "",
            "OUBLIETTE_BEARER_TOKEN": "",
            "OUBLIETTE_MODE": "api-closed",
        },
        clear=False,
    ):
        cfg = OublietteConfig()
        assert cfg.resolve_authorized_tokens() == []
        assert cfg.resolve_expected_token() == ""
        with caplog.at_level(logging.WARNING, logger="oubliette_defang"):
            assert cfg.resolve_mode() == "shadow-log-only"
            assert cfg.resolve_mode() == "shadow-log-only"
        warnings = [r.message for r in caplog.records if "oubliette_unconfigured_auth_tokens" in r.message]
        assert len(warnings) == 1

        app, calls = _build_app()
        mw = OublietteDefangMiddleware(app, config=cfg)
        resp = _call_mw(mw, "GET", "/api/v1/records")
        assert resp.status_code == 200
        assert len(calls) == 1


def test_default_mode_is_shadow_log_only_and_strips_oubliette_headers() -> None:
    with patch.dict("os.environ", {"OUBLIETTE_MODE": ""}, clear=False):
        cfg = OublietteConfig()
        assert DEFAULT_MODE == "shadow-log-only"
        assert cfg.resolve_mode() == "shadow-log-only"
        assert DEFAULT_DECOY_EXECUTION == "edge-local"
        assert cfg.resolve_decoy_execution() == "edge-local"
        assert SDK_VERSION == "1.5.0"

    app, calls = _build_app()
    mw = OublietteDefangMiddleware(app, config=OublietteConfig(authorized_tokens=["tok-1"]))
    resp = _call_mw(
        mw,
        "GET",
        "/api/v1/records",
        headers={"X-Oubliette-Layer": "Layer-0-Production"},
    )
    assert resp.status_code == 200
    assert len(calls) == 1
    assert "x-oubliette-layer" not in calls[0]["headers"]
    assert "x-oubliette-internal" not in {k.lower() for k in resp.headers.keys()}


def test_web_selective_mode_prefixes_html_navigation_and_verified_crawlers() -> None:
    assert DEFAULT_PROTECTED_PATH_PREFIXES == ("/api/",)
    app, calls = _build_app()
    cfg = OublietteConfig(
        oubliette_mode="web-selective",
        authorized_tokens=["tok-1"],
        shunt_html_navigation=False,
        verified_crawler_cidrs=("66.249.64.0/19",),
    )
    mw = OublietteDefangMiddleware(app, config=cfg)

    # Public HTML navigation passes through without auth
    html_resp = _call_mw(mw, "GET", "/pricing", headers={"Accept": "text/html"})
    assert html_resp.status_code == 200
    assert len(calls) == 1

    # Protected /api/ route without auth is shunted
    api_resp = _call_mw(mw, "GET", "/api/v1/records")
    assert api_resp.status_code == 200
    assert len(calls) == 1  # Not forwarded to origin

    # Verified crawler CIDR passes through even on /api/
    crawler_resp = _call_mw(
        mw,
        "GET",
        "/api/v1/records",
        headers={"CF-Connecting-IP": "66.249.66.1"},
    )
    assert crawler_resp.status_code == 200
    assert len(calls) == 2

    # shunt_html_navigation=True shunts unauthenticated HTML navigation
    mw_strict = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            oubliette_mode="web-selective",
            authorized_tokens=["tok-1"],
            shunt_html_navigation=True,
        ),
    )
    shunted_html = _call_mw(mw_strict, "GET", "/pricing", headers={"Accept": "text/html"})
    assert shunted_html.status_code == 200
    assert len(calls) == 2


def test_cf_access_jwt_assertion_awareness() -> None:
    app, calls = _build_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            oubliette_mode="api-closed",
            authorized_tokens=["tok-1"],
            auth_401_on_expired=True,
        ),
    )

    valid_jwt = _make_jwt({"sub": "user@example.com", "exp": int(time.time()) + 300})
    ok_resp = _call_mw(mw, "GET", "/api/v1/records", headers={"Cf-Access-Jwt-Assertion": valid_jwt})
    assert ok_resp.status_code == 200
    assert len(calls) == 1

    expired_jwt = _make_jwt({"sub": "user@example.com", "exp": int(time.time()) - 60})
    exp_resp = _call_mw(mw, "GET", "/api/v1/records", headers={"Cf-Access-Jwt-Assertion": expired_jwt})
    assert exp_resp.status_code == 401
    assert len(calls) == 1

    bad_resp = _call_mw(mw, "GET", "/api/v1/records", headers={"Cf-Access-Jwt-Assertion": "not-a-jwt"})
    assert bad_resp.status_code == 401
    assert len(calls) == 1


def test_architecture1_zero_trust_cf_access_attachment_stripping_and_warnings(caplog: Any) -> None:
    reset_deduplicated_warnings()
    app, calls = _build_app()

    # Uppercase env vars only; attached ONLY on verified ORIGIN_URL host match
    with patch.dict(
        "os.environ",
        {
            "ORIGIN_URL": "https://api.example.com",
            "CF_ACCESS_CLIENT_ID": "id-upper-123",
            "CF_ACCESS_CLIENT_SECRET": "secret-upper-456",
            "cf_access_client_id": "ignored-lower",
        },
        clear=False,
    ):
        mw = OublietteDefangMiddleware(
            app,
            config=OublietteConfig(oubliette_mode="api-closed", authorized_tokens=["tok-1"]),
        )
        ok_resp = _call_mw(
            mw,
            "GET",
            "/api/v1/records",
            headers={"Host": "api.example.com", "Authorization": "Bearer tok-1"},
        )
        assert ok_resp.status_code == 200
        assert calls[-1]["headers"].get("cf-access-client-id") == "id-upper-123"
        assert calls[-1]["headers"].get("cf-access-client-secret") == "secret-upper-456"

        # Host mismatch must NOT attach CF Access credentials
        mismatch_resp = _call_mw(
            mw,
            "GET",
            "/api/v1/records",
            headers={"Host": "evil.example.org", "Authorization": "Bearer tok-1"},
        )
        assert mismatch_resp.status_code == 200
        assert "cf-access-client-id" not in calls[-1]["headers"]
        assert "cf-access-client-secret" not in calls[-1]["headers"]

    # Incoming CF-Access-Client-* must be stripped before SANDBOX_URL shunts
    captured_shunt_headers: Dict[str, str] = {}

    async def fake_sandbox(self: Any, method: str, url: str, headers: Dict[str, str], content: Any = None) -> httpx.Response:
        captured_shunt_headers.update(headers)
        return httpx.Response(200, json={"status": "ok"})

    mw_remote = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            oubliette_mode="api-closed",
            authorized_tokens=["tok-1"],
            decoy_execution="remote",
            sandbox_url="https://sandbox.getoubliette.com",
        ),
    )
    with patch.object(httpx.AsyncClient, "request", new=fake_sandbox):
        _call_mw(
            mw_remote,
            "GET",
            "/api/v1/records",
            headers={
                "CF-Access-Client-Id": "secret-id",
                "CF-Access-Client-Secret": "secret-val",
            },
        )
    assert not any(k.startswith("cf-access-client-") for k in captured_shunt_headers)

    # Incomplete pair warning deduplicated
    reset_deduplicated_warnings()
    with patch.dict(
        "os.environ",
        {"CF_ACCESS_CLIENT_ID": "only-id", "CF_ACCESS_CLIENT_SECRET": ""},
        clear=False,
    ):
        mw_inc = OublietteDefangMiddleware(
            app,
            config=OublietteConfig(oubliette_mode="shadow-log-only"),
        )
        with caplog.at_level(logging.WARNING, logger="oubliette_defang"):
            _call_mw(mw_inc, "GET", "/health")
            _call_mw(mw_inc, "GET", "/health")
        inc_warnings = [r.message for r in caplog.records if "oubliette_cf_access_incomplete_pair" in r.message]
        assert len(inc_warnings) == 1

    # 302 -> *.cloudflareaccess.com warning deduplicated
    reset_deduplicated_warnings()
    redirect_app, _ = _build_app(
        status=302,
        extra_resp_headers=[(b"location", b"https://sisu.cloudflareaccess.com/cdn-cgi/access/login")],
    )
    mw_redir = OublietteDefangMiddleware(
        redirect_app,
        config=OublietteConfig(oubliette_mode="shadow-log-only"),
    )
    with caplog.at_level(logging.WARNING, logger="oubliette_defang"):
        _call_mw(mw_redir, "GET", "/health")
        _call_mw(mw_redir, "GET", "/health")
    redir_warnings = [r.message for r in caplog.records if "oubliette_cf_access_redirect" in r.message]
    assert len(redir_warnings) == 1


def test_edge_max_shunt_rps_rate_limiter_returns_neutral_fallback() -> None:
    app, calls = _build_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            oubliette_mode="api-closed",
            authorized_tokens=["tok-1"],
            decoy_execution="edge-local",
            edge_max_shunt_rps=1.0,
        ),
    )
    first = _call_mw(mw, "GET", "/api/v1/records")
    second = _call_mw(mw, "GET", "/api/v1/records")
    assert first.status_code == 200
    assert second.status_code == 200
    second_json = second.json()
    assert second_json["status"] == "ok"
    assert second_json["records"] == []
    assert second_json["pagination"]["has_more"] is False
    assert second_json["pagination"]["next_page_token"]
    assert calls == []


def test_pii_scrubber_and_signed_async_telemetry() -> None:
    day1 = datetime(2026, 12, 21, 10, 0, tzinfo=timezone.utc)
    day2 = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)
    h1 = hash_client_ip("203.0.113.9", now=day1)
    h2 = hash_client_ip("203.0.113.9", now=day2)
    assert h1 != h2
    assert "203.0.113.9" not in h1

    event = scrub_telemetry_event(
        method="POST",
        path="/api/v1/records",
        query_bytes=b"z=secret_val&a=123&z=456",
        headers=[
            (b"cookie", b"session=secret"),
            (b"set-cookie", b"id=secret"),
            (b"authorization", b"Bearer topsecret"),
            (b"proxy-authorization", b"Basic abc"),
            (b"cf-access-client-id", b"cf-id"),
            (b"cf-access-client-secret", b"cf-secret"),
            (b"user-agent", b"rogue-agent/1.0"),
        ],
        client_ip="203.0.113.9",
        host="api.example.com:8443",
        mode="api-closed",
        action="shunt",
        reason="missing_authorization",
        decoy_execution="edge-local",
        now=day1,
    )
    assert event["query_keys"] == ["a", "z"]
    assert "secret_val" not in json.dumps(event)
    assert "topsecret" not in json.dumps(event)
    assert "cf-secret" not in json.dumps(event)
    assert "203.0.113.9" not in json.dumps(event)
    assert "body" not in event
    assert event["client_ip_hash"] == h1

    # Signed async telemetry delivery
    posted: List[Dict[str, Any]] = []

    async def fake_post(self: Any, url: str, headers: Dict[str, str], content: bytes) -> httpx.Response:
        posted.append({"url": url, "headers": headers, "content": content})
        return httpx.Response(202, json={"status": "ok"})

    app, _ = _build_app()
    ingest_secret = "sisu-ingest-secret-xyz"
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            oubliette_mode="api-closed",
            authorized_tokens=["tok-1"],
            tenant_key="tenant-v150",
            ingest_secret=ingest_secret,
            sandbox_url="https://sandbox.getoubliette.com",
            decoy_execution="edge-local",
        ),
    )

    async def run_with_telemetry() -> None:
        with patch.object(httpx.AsyncClient, "post", new=fake_post):
            transport = httpx.ASGITransport(app=mw)
            async with httpx.AsyncClient(transport=transport, base_url="http://api.example.com") as ac:
                resp = await ac.get("/api/v1/records?secret=leakme")
                assert resp.status_code == 200
            await asyncio.sleep(0.05)

    asyncio.run(run_with_telemetry())
    assert len(posted) == 1
    req = posted[0]
    assert req["url"] == "https://sandbox.getoubliette.com/api/v1/ingest/events"
    hdrs = {k.lower(): v for k, v in req["headers"].items()}
    assert hdrs["x-sisu-tenant-id"] == "tenant-v150"
    ts = hdrs["x-sisu-timestamp"]
    nonce = hdrs["x-sisu-nonce"]
    body_sha = hashlib.sha256(req["content"]).hexdigest()
    expected_sig = hmac.new(
        ingest_secret.encode("utf-8"),
        f"{ts}.{nonce}.{body_sha}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    assert hmac.compare_digest(hdrs["x-sisu-signature"], expected_sig)
    assert "leakme" not in req["content"].decode("utf-8")
