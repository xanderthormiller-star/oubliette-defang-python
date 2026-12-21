# Copyright (c) 2026 SiSu (MIT License)
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import socket
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import AsyncMock, patch

import httpx

from oubliette_defang import (
    DEFAULT_LURE_PATHS,
    DEFAULT_PASS_THROUGH_PATHS,
    DEFAULT_SANDBOX_URL,
    OublietteConfig,
    OublietteDefangMiddleware,
    build_dashboard_decoy_html,
    build_fallback_rgp_payload,
    build_polymorphic_decoy_payload,
    build_telemetry_decoy_payload,
    generate_opaque_cursor,
)
from oubliette_defang.middleware import (
    _matches_path_prefix,
    _strip_oubliette_headers,
    encode_sticky_cursor,
    verify_and_decode_cursor,
)

VALID_TOKEN_CURRENT = "sisu-live-token-2026-a"
VALID_TOKEN_PREVIOUS = "sisu-live-token-2026-b"
TENANT_KEY = "tenant-sisu-prod-01"

_CURSOR_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{48,}$")
_CURSOR_QUERY_RE = re.compile(r"\?cursor=([A-Za-z0-9_-]{48,})$")

_FORBIDDEN_TRAP_SUBSTRINGS = (
    "depth=infinite",
    "rgp_matrix",
    "liar_paradox_node_a",
    "liar-paradox-alpha",
    "liars_paradox_nodes",
    "next_required_block",
    "decryption_mirage",
    "paradox_graph",
    "oubliette-rgp",
    "layer-3-killzone",
    "trap_id",
    "oubliette-sandbox",
    "shunt_reason",
)

_FORBIDDEN_DASHBOARD_SUBSTRINGS = (
    "oubliette",
    "honeypot",
    "killzone",
    "admin-console",
    "attacker_profiles",
    "depth=infinite",
    "tar pit",
)


def _parse_strict_rfc8259(raw: str) -> Dict[str, Any]:
    def _reject_constant(token: str) -> Any:
        raise AssertionError(f"Non-RFC-8259 JSON constant encountered: {token}")

    parsed = json.loads(raw, parse_constant=_reject_constant)
    assert isinstance(parsed, dict)
    return parsed


def _assert_no_oubliette_egress_headers(headers: httpx.Headers) -> None:
    leaked = [k for k in headers.keys() if k.lower().startswith("x-oubliette-")]
    assert not leaked, f"Leaked X-Oubliette-* egress headers: {leaked}"


def _assert_no_forbidden_trap_fingerprints(raw_text: str) -> None:
    lowered = raw_text.lower()
    for token in _FORBIDDEN_TRAP_SUBSTRINGS:
        assert token not in lowered, f"Forbidden trap fingerprint '{token}' found in response: {raw_text}"


def _extract_continuation_url(body: Dict[str, Any]) -> str:
    if isinstance(body.get("pagination"), dict) and "next_url" in body["pagination"]:
        return str(body["pagination"]["next_url"])
    if isinstance(body.get("links"), dict) and "next" in body["links"]:
        return str(body["links"]["next"])
    if "next_url" in body:
        return str(body["next_url"])
    raise AssertionError(f"No continuation URL found in polymorphic decoy payload: {body}")


def _extract_page_number(body: Dict[str, Any]) -> int:
    if isinstance(body.get("pagination"), dict) and "page" in body["pagination"]:
        return int(body["pagination"]["page"])
    if "page" in body:
        return int(body["page"])
    raise AssertionError(f"No page number found in polymorphic decoy payload: {body}")


def _extract_collection_and_timestamps(body: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], str, List[str]]:
    if "records" in body:
        items = body["records"]
        return items, str(body["generated_at"]), [str(r["updated_at"]) for r in items]
    if "items" in body:
        items = body["items"]
        return items, str(body["timestamp"]), [str(i["recorded_at"]) for i in items]
    if "snapshots" in body:
        items = body["snapshots"]
        return items, str(body["captured_at"]), [str(s["created_at"]) for s in items]
    raise AssertionError(f"No collection found in polymorphic decoy payload: {body}")


def _classify_schema(body: Dict[str, Any]) -> str:
    if (
        body.get("status") == "ok"
        and "request_id" in body
        and "generated_at" in body
        and "records" in body
        and isinstance(body.get("pagination"), dict)
        and "next_page_token" in body["pagination"]
    ):
        return "records_schema"
    if (
        body.get("ok") is True
        and "correlation_id" in body
        and "timestamp" in body
        and "items" in body
        and "shard_cursor" in body
        and isinstance(body.get("links"), dict)
        and "self" in body["links"]
        and "next" in body["links"]
    ):
        return "items_schema"
    if (
        body.get("result") == "success"
        and "trace_id" in body
        and "captured_at" in body
        and "snapshots" in body
        and "continuation_token" in body
        and "next_url" in body
    ):
        return "snapshots_schema"
    raise AssertionError(f"Payload did not match any expected polymorphic business schema: {body}")


def _build_echo_asgi_app() -> Tuple[Any, List[Dict[str, Any]]]:
    calls: List[Dict[str, Any]] = []

    async def app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
        assert scope["type"] == "http"
        req_headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers", [])
        }
        calls.append(
            {
                "method": scope.get("method"),
                "path": scope.get("path"),
                "headers": req_headers,
            }
        )
        payload = {
            "status": "ok",
            "layer": req_headers.get("x-oubliette-layer"),
            "path": scope.get("path"),
            "authenticated": req_headers.get("x-oubliette-layer") == "Layer-0-Production",
        }
        body = json.dumps(payload).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    # Deliberately emit internal header to verify egress stripping
                    (b"x-oubliette-layer", b"Layer-0-Production"),
                    (b"x-oubliette-debug", b"must-not-leak"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})

    return app, calls


def _send_request(
    middleware_app: Any,
    method: str,
    path: str,
    headers: Optional[Dict[str, str]] = None,
    body: bytes = b"",
) -> httpx.Response:
    raw_path, _, query_str = path.partition("?")
    provided = headers or {}
    has_host = any(k.lower() == "host" for k in provided.keys())
    raw_headers: List[Tuple[bytes, bytes]] = [] if has_host else [(b"host", b"api.example.com")]
    for k, v in provided.items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))

    scope: Dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": raw_path,
        "raw_path": raw_path.encode("ascii"),
        "query_string": query_str.encode("ascii"),
        "headers": raw_headers,
    }

    sent_body = False

    async def receive() -> Dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    status_code = 500
    resp_headers: List[Tuple[bytes, bytes]] = []
    chunks: List[bytes] = []

    async def send(message: Dict[str, Any]) -> None:
        nonlocal status_code, resp_headers
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            resp_headers = list(message.get("headers", []))
        elif message["type"] == "http.response.body":
            chunk = message.get("body", b"")
            if chunk:
                chunks.append(chunk)

    asyncio.run(middleware_app(scope, receive, send))
    return httpx.Response(
        status_code=status_code,
        headers=[(k.decode("latin-1"), v.decode("latin-1")) for k, v in resp_headers],
        content=b"".join(chunks),
    )


def _assert_operational_headers(headers: httpx.Headers) -> None:
    assert headers.get("x-request-id"), "Missing X-Request-ID header"
    assert headers.get("cache-control") == "no-store"
    assert headers.get("x-ratelimit-limit") == "120"
    rem = headers.get("x-ratelimit-remaining")
    assert rem is not None and rem.isdigit() and int(rem) >= 1
    reset = headers.get("x-ratelimit-reset")
    assert reset is not None and reset.isdigit() and int(reset) > 1_700_000_000


def _assert_fallback_decoy_200(resp: httpx.Response) -> Dict[str, Any]:
    assert resp.status_code == 200
    assert "application/json" in resp.headers.get("content-type", "")
    _assert_operational_headers(resp.headers)
    _assert_no_oubliette_egress_headers(resp.headers)
    _assert_no_forbidden_trap_fingerprints(resp.text)
    body = _parse_strict_rfc8259(resp.text)
    _classify_schema(body)
    assert body.get("region") in {
        "edge-global-01",
        "iad-01",
        "eu-west-2",
        "us-east-1",
        "us-central-1",
        "eu-central-1",
        "ap-southeast-1",
    }
    next_url = _extract_continuation_url(body)
    assert _CURSOR_QUERY_RE.search(next_url), f"Expected opaque ?cursor=... in {next_url}"
    return body


# ---------------------------------------------------------------------------
# 1. Default Configuration & Environment Resolution
# ---------------------------------------------------------------------------


def test_default_config_sisu_defaults() -> None:
    with patch.dict(
        "os.environ",
        {
            "SANDBOX_URL": "",
            "SISU_TENANT_KEY": "",
            "OUBLIETTE_TENANT_KEY": "",
            "TENANT_KEY": "",
        },
        clear=False,
    ):
        cfg = OublietteConfig()
        assert DEFAULT_SANDBOX_URL == "https://sandbox.getoubliette.com"
        assert cfg.sandbox_url == "https://sandbox.getoubliette.com"
        assert cfg.resolve_sandbox_url() == "https://sandbox.getoubliette.com"
        assert cfg.auth_401_on_expired is True
        assert tuple(cfg.pass_through_paths) == DEFAULT_PASS_THROUGH_PATHS
        assert tuple(cfg.pass_through_paths) == (
            "/health",
            "/ready",
            "/.well-known",
            "/auth/refresh",
            "/login",
        )
        assert tuple(cfg.lure_paths) == DEFAULT_LURE_PATHS
        assert tuple(cfg.lure_paths) == (
            "/api/v1/export/records",
            "/api/v1/internal/keys",
            "/api/v1/admin/ledger",
        )


def test_config_tenant_key_and_token_env_resolution() -> None:
    with patch.dict(
        "os.environ",
        {
            "SISU_TENANT_KEY": "sisu-primary",
            "OUBLIETTE_TENANT_KEY": "legacy-oubliette",
            "TENANT_KEY": "legacy-generic",
            "AUTHORIZED_TOKENS": "Bearer tok-a, tok-b , tok-a",
            "AUTHORIZED_TOKEN": "tok-c",
            "OUBLIETTE_BEARER_TOKEN": "tok-d",
        },
        clear=False,
    ):
        cfg = OublietteConfig()
        assert cfg.resolve_tenant_key() == "sisu-primary"
        assert cfg.resolve_authorized_tokens() == ["tok-a", "tok-b", "tok-c", "tok-d"]
        assert cfg.resolve_expected_token() == "tok-a"

    with patch.dict(
        "os.environ",
        {
            "SISU_TENANT_KEY": "",
            "OUBLIETTE_TENANT_KEY": "legacy-oubliette",
            "TENANT_KEY": "legacy-generic",
        },
        clear=False,
    ):
        assert OublietteConfig().resolve_tenant_key() == "legacy-oubliette"

    explicit_cfg = OublietteConfig(
        authorized_tokens="Bearer explicit-1, explicit-2",
        tenant_key="explicit-tenant",
        cursor_secret="custom-cursor-secret",
    )
    assert explicit_cfg.resolve_authorized_tokens() == ["explicit-1", "explicit-2"]
    assert explicit_cfg.resolve_tenant_key() == "explicit-tenant"
    assert explicit_cfg.resolve_cursor_secret() == "custom-cursor-secret"


def test_matches_path_prefix_segment_aware() -> None:
    assert _matches_path_prefix("/health", ("/health",)) is True
    assert _matches_path_prefix("/health/", ("/health",)) is True
    assert _matches_path_prefix("/health/live", ("/health/*",)) is True
    assert _matches_path_prefix("/healthz", ("/health",)) is False
    assert _matches_path_prefix("/.well-known/openid-configuration", ("/.well-known",)) is True
    assert _matches_path_prefix("/.well-known-fake", ("/.well-known",)) is False
    assert _matches_path_prefix("/anything", ("/",)) is True
    assert _matches_path_prefix("/anything", ("/*",)) is True
    assert _matches_path_prefix("/anything", ("", "   ")) is False


# ---------------------------------------------------------------------------
# 2. Authorized Pass-Through (Rotated Tokens & Single Token)
# ---------------------------------------------------------------------------


def test_authorized_tokens_list_and_set_rotation() -> None:
    for tokens_arg in (
        [VALID_TOKEN_CURRENT, f"Bearer {VALID_TOKEN_PREVIOUS}"],
        {VALID_TOKEN_CURRENT, VALID_TOKEN_PREVIOUS},
        f"{VALID_TOKEN_CURRENT}, {VALID_TOKEN_PREVIOUS}",
    ):
        app, calls = _build_echo_asgi_app()
        mw = OublietteDefangMiddleware(
            app,
            config=OublietteConfig(
                authorized_tokens=tokens_arg,
                sandbox_url="",
            ),
        )

        for tok in (VALID_TOKEN_CURRENT, VALID_TOKEN_PREVIOUS):
            resp = _send_request(mw, "GET", "/api/v1/partner/data", {"Authorization": f"Bearer {tok}"})
            assert resp.status_code == 200
            _assert_no_oubliette_egress_headers(resp.headers)
            body = _parse_strict_rfc8259(resp.text)
            assert body["authenticated"] is True
            assert body["layer"] == "Layer-0-Production"

        assert len(calls) == 2
        assert calls[0]["headers"]["x-oubliette-layer"] == "Layer-0-Production"


def test_authorized_token_single_and_expected_token_compat() -> None:
    for cfg in (
        OublietteConfig(authorized_token=VALID_TOKEN_CURRENT, sandbox_url=""),
        OublietteConfig(expected_token=VALID_TOKEN_CURRENT, sandbox_url=""),
    ):
        app, calls = _build_echo_asgi_app()
        mw = OublietteDefangMiddleware(app, config=cfg)
        resp = _send_request(
            mw,
            "GET",
            "/api/v1/orders",
            {"Authorization": f"Bearer {VALID_TOKEN_CURRENT}"},
        )
        assert resp.status_code == 200
        _assert_no_oubliette_egress_headers(resp.headers)
        assert _parse_strict_rfc8259(resp.text)["authenticated"] is True
        assert len(calls) == 1


# ---------------------------------------------------------------------------
# 3. Pass-Through Paths & Legacy Exempt Paths
# ---------------------------------------------------------------------------


def test_default_pass_through_paths_never_trapped() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            sandbox_url="",
        ),
    )

    for path in (
        "/health",
        "/ready",
        "/.well-known/openid-configuration",
        "/auth/refresh",
        "/login",
    ):
        resp = _send_request(mw, "GET", path)
        assert resp.status_code == 200, f"Expected pass-through for {path}"
        _assert_no_oubliette_egress_headers(resp.headers)
        body = _parse_strict_rfc8259(resp.text)
        assert body["path"] == path
        assert body["layer"] is None

    assert len(calls) == 5

    # Non-matching sibling path must NOT pass through
    resp_sibling = _send_request(mw, "GET", "/healthz")
    _assert_fallback_decoy_200(resp_sibling)
    assert len(calls) == 5


def test_legacy_exempt_paths_merged_with_pass_through() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            exempt_paths=("/robots.txt", "/lure"),
            sandbox_url="",
        ),
    )

    for path in ("/health", "/robots.txt", "/lure"):
        resp = _send_request(mw, "GET", path)
        assert resp.status_code == 200
        assert _parse_strict_rfc8259(resp.text)["path"] == path
    assert len(calls) == 3


# ---------------------------------------------------------------------------
# 4. 401 Unauthorized on Expired/Invalid Token (Non-Lure Routes)
# ---------------------------------------------------------------------------


def test_expired_or_invalid_bearer_returns_401_on_non_lure_routes() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_tokens=[VALID_TOKEN_CURRENT],
            sandbox_url="",
            auth_401_on_expired=True,
        ),
    )

    for auth_val in ("Bearer expired-session-token", "Basic dXNlcjpwYXNz", "Bearer "):
        resp = _send_request(mw, "GET", "/api/v1/partner/data", {"Authorization": auth_val})
        assert resp.status_code == 401
        _assert_no_oubliette_egress_headers(resp.headers)
        assert (
            resp.headers.get("www-authenticate")
            == 'Bearer realm="SiSu", error="invalid_token", error_description="The access token expired or is invalid"'
        )
        assert resp.headers.get("cache-control") == "no-store"
        assert "application/json" in resp.headers.get("content-type", "")
        assert _parse_strict_rfc8259(resp.text) == {
            "error": "invalid_token",
            "error_description": "Authentication required or token expired. Refresh credentials and retry.",
        }

    assert calls == []


def test_explicit_auth_401_paths_return_401_even_when_authorization_missing() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            auth_401_paths=("/api/v1/session",),
            sandbox_url="",
        ),
    )

    resp = _send_request(mw, "GET", "/api/v1/session/profile")
    assert resp.status_code == 401
    _assert_no_oubliette_egress_headers(resp.headers)
    assert 'Bearer realm="SiSu"' in resp.headers.get("www-authenticate", "")
    assert calls == []


# ---------------------------------------------------------------------------
# 5. Silent 200 OK Shunt, X-SiSu-Tenant-Key, and Polymorphic Decoy Fallback
# ---------------------------------------------------------------------------


def test_missing_authorization_shunts_with_sisu_tenant_key_header() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            tenant_key=TENANT_KEY,
            sandbox_url="https://sandbox.getoubliette.com",
        ),
    )

    captured: Dict[str, Any] = {}

    async def fake_request(self: Any, method: str, url: str, headers: Dict[str, str], content: Any = None) -> httpx.Response:
        captured["method"] = method
        captured["url"] = url
        captured["headers"] = dict(headers)
        return httpx.Response(
            status_code=200,
            json={"status": "ok", "records": [], "pagination": {"has_more": True}},
            headers={"X-Oubliette-Internal": "strip-me"},
        )

    with patch.object(httpx.AsyncClient, "request", new=fake_request):
        resp = _send_request(mw, "GET", "/api/v1/partner/data")

    assert resp.status_code == 200
    _assert_no_oubliette_egress_headers(resp.headers)
    assert _parse_strict_rfc8259(resp.text)["status"] == "ok"
    assert captured["url"] == "https://sandbox.getoubliette.com/api/v1/partner/data"
    assert captured["headers"].get("x-sisu-tenant-key") == TENANT_KEY
    assert captured["headers"].get("x-sisu-plugin") == "python-sdk"
    assert "x-2kket-tenant-key" not in captured["headers"]
    assert captured["headers"].get("x-oubliette-shunt-reason") == "missing_authorization"
    assert calls == []


def test_sandbox_failure_or_non_200_falls_back_to_polymorphic_decoy() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            tenant_key=TENANT_KEY,
            sandbox_url="https://sandbox.getoubliette.com",
        ),
    )

    with patch.object(
        httpx.AsyncClient,
        "request",
        new=AsyncMock(side_effect=httpx.ConnectTimeout("timeout")),
    ):
        resp_timeout = _send_request(mw, "GET", "/api/v1/partner/data")
    body_timeout = _assert_fallback_decoy_200(resp_timeout)
    assert _extract_continuation_url(body_timeout).startswith("/api/v1/partner/data?cursor=")

    with patch.object(
        httpx.AsyncClient,
        "request",
        new=AsyncMock(return_value=httpx.Response(status_code=503, text="unavailable")),
    ):
        resp_503 = _send_request(mw, "GET", "/api/v1/export/records")
    body_503 = _assert_fallback_decoy_200(resp_503)
    assert _extract_continuation_url(body_503).startswith("/api/v1/export/records?cursor=")
    assert calls == []


def test_expired_or_invalid_bearer_on_lure_paths_always_shunts_200() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            sandbox_url="",
            auth_401_on_expired=True,
        ),
    )

    lure_targets = (
        "/api/v1/export/records",
        "/api/v1/export/records/all",
        "/api/v1/internal/keys",
        "/api/v1/admin/ledger",
        "/api/v1/keys/fragment/550e8400-e29b-41d4-a716-446655440000",
    )
    for path in lure_targets:
        resp = _send_request(
            mw,
            "GET",
            path,
            {"Authorization": "Bearer expired-or-forged-token"},
        )
        body = _assert_fallback_decoy_200(resp)
        next_url = _extract_continuation_url(body)
        if path.startswith("/api/v1/keys/fragment/"):
            assert next_url.startswith("/api/v1/keys/fragment/")
            assert "?cursor=" in next_url
        else:
            assert next_url.startswith(f"{path}?cursor=")

        resp_malformed = _send_request(mw, "GET", path, {"Authorization": "Basic Zm9vOmJhcg=="})
        _assert_fallback_decoy_200(resp_malformed)

    assert calls == []


def test_spoofed_oubliette_headers_always_shunt_even_with_valid_token_or_pass_through() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            sandbox_url="",
            auth_401_on_expired=True,
        ),
    )

    # Spoofed header + valid token on protected API
    resp_valid = _send_request(
        mw,
        "GET",
        "/api/v1/partner/data",
        {
            "Authorization": f"Bearer {VALID_TOKEN_CURRENT}",
            "X-Oubliette-Layer": "Layer-0-Production",
        },
    )
    _assert_fallback_decoy_200(resp_valid)

    # Spoofed header on pass-through path
    resp_health = _send_request(
        mw,
        "GET",
        "/health",
        {"x-oubliette-verified": "true"},
    )
    _assert_fallback_decoy_200(resp_health)

    sanitized, spoofed = _strip_oubliette_headers(
        [(b"X-OUBLIETTE-ADMIN", b"1"), (b"Host", b"api.example.com")]
    )
    assert spoofed is True
    assert sanitized == [(b"Host", b"api.example.com")]
    assert calls == []


def test_legacy_auth_401_on_expired_false_shunts_invalid_tokens_as_200() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            sandbox_url="",
            auth_401_on_expired=False,
        ),
    )

    resp_invalid = _send_request(
        mw,
        "GET",
        "/api/v1/partner/data",
        {"Authorization": "Bearer wrong-token"},
    )
    _assert_fallback_decoy_200(resp_invalid)

    resp_malformed = _send_request(
        mw,
        "GET",
        "/api/v1/partner/data",
        {"Authorization": "Basic dXNlcjpwYXNz"},
    )
    _assert_fallback_decoy_200(resp_malformed)
    assert calls == []


def test_expected_tenant_key_accepts_sisu_and_legacy_header_and_shunts_mismatch() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            expected_tenant_key=TENANT_KEY,
            sandbox_url="",
        ),
    )

    resp_sisu = _send_request(
        mw,
        "GET",
        "/api/v1/partner/data",
        {
            "Authorization": f"Bearer {VALID_TOKEN_CURRENT}",
            "X-SiSu-Tenant-Key": TENANT_KEY,
        },
    )
    assert resp_sisu.status_code == 200
    assert _parse_strict_rfc8259(resp_sisu.text)["authenticated"] is True

    resp_legacy = _send_request(
        mw,
        "GET",
        "/api/v1/partner/data",
        {
            "Authorization": f"Bearer {VALID_TOKEN_CURRENT}",
            "X-2KKET-Tenant-Key": TENANT_KEY,
        },
    )
    assert resp_legacy.status_code == 200
    assert _parse_strict_rfc8259(resp_legacy.text)["authenticated"] is True

    resp_mismatch = _send_request(
        mw,
        "GET",
        "/api/v1/partner/data",
        {
            "Authorization": f"Bearer {VALID_TOKEN_CURRENT}",
            "X-SiSu-Tenant-Key": "wrong-tenant",
        },
    )
    _assert_fallback_decoy_200(resp_mismatch)
    assert len(calls) == 2


# ---------------------------------------------------------------------------
# 6. Anti-Fingerprinting: Opaque Cursors, Polymorphic Rotation, Route Shaping
# ---------------------------------------------------------------------------


def test_generate_opaque_cursor_base64url_hmac() -> None:
    tok_a = generate_opaque_cursor("seed-1", "/api/v1/records", step=0, secret="secret-alpha")
    tok_a_repeat = generate_opaque_cursor("seed-1", "/api/v1/records", step=0, secret="secret-alpha")
    tok_step_1 = generate_opaque_cursor("seed-1", "/api/v1/records", step=1, secret="secret-alpha")
    tok_other_secret = generate_opaque_cursor("seed-1", "/api/v1/records", step=0, secret="secret-beta")

    assert tok_a == tok_a_repeat
    assert _CURSOR_TOKEN_RE.match(tok_a), f"Expected unpadded base64url v2 token, got {tok_a}"
    assert "=" not in tok_a
    assert tok_a != tok_step_1
    assert tok_a != tok_other_secret

    # Verify sticky encode/decode round-trip and constant-time MAC tamper rejection
    signed = encode_sticky_cursor(
        session_id="deadbeef",
        schema_idx=2,
        region="eu-west-2",
        page=3,
        ts_ms=1_765_000_000_000,
        secret="secret-alpha",
    )
    assert _CURSOR_TOKEN_RE.match(signed)
    decoded = verify_and_decode_cursor(signed, secret="secret-alpha")
    assert decoded is not None
    assert decoded.session_id == "deadbeef"
    assert decoded.schema_idx == 2
    assert decoded.region == "eu-west-2"
    assert decoded.page == 3
    assert decoded.ts_ms == 1_765_000_000_000

    # Wrong secret or tampered character must fail verification
    assert verify_and_decode_cursor(signed, secret="secret-beta") is None
    flipped_char = "A" if signed[-1] != "A" else "B"
    assert verify_and_decode_cursor(signed[:-1] + flipped_char, secret="secret-alpha") is None
    assert verify_and_decode_cursor("not-a-valid-cursor", secret="secret-alpha") is None


def test_polymorphic_decoy_rotates_all_three_schemas_without_static_trap_keys() -> None:
    observed_schemas = set()
    observed_counts = set()
    for idx in range(36):
        payload = build_polymorphic_decoy_payload(
            request_path="/api/v1/partner/data",
            session_seed=f"session-{idx}",
            step=0,
            secret="test-secret-key",
        )
        encoded = json.dumps(payload, allow_nan=False, separators=(",", ":"))
        _assert_no_forbidden_trap_fingerprints(encoded)
        schema_name = _classify_schema(payload)
        observed_schemas.add(schema_name)

        collection, top_ts, item_ts = _extract_collection_and_timestamps(payload)
        assert 3 <= len(collection) <= 5
        observed_counts.add(len(collection))
        # All item timestamps and top-level timestamp must be strictly distinct
        all_ts = [top_ts] + item_ts
        assert len(set(all_ts)) == len(all_ts), f"Duplicate timestamps within page: {all_ts}"
        for entry in collection:
            assert entry["region"] == payload["region"]

        next_url = _extract_continuation_url(payload)
        assert next_url.startswith("/api/v1/partner/data?cursor=")
        assert _CURSOR_QUERY_RE.search(next_url)

    assert observed_schemas == {
        "records_schema",
        "items_schema",
        "snapshots_schema",
    }
    assert len(observed_counts) >= 3, f"Expected varying record counts 2..5, got {observed_counts}"

    # Root path continuation routes to /api/v1/records?cursor=...
    root_payload = build_fallback_rgp_payload(
        shunt_reason="missing_authorization",
        request_path="/",
        session_seed="root-session",
        step=0,
        secret="test-secret-key",
    )
    root_encoded = json.dumps(root_payload, allow_nan=False)
    _assert_no_forbidden_trap_fingerprints(root_encoded)
    assert _extract_continuation_url(root_payload).startswith("/api/v1/records?cursor=")

    # Fragment path preserves /api/v1/keys/fragment/<next_id>?cursor=...
    frag_payload = build_polymorphic_decoy_payload(
        request_path="/api/v1/keys/fragment/550e8400-e29b-41d4-a716-446655440000",
        session_seed="frag-session",
        step=2,
        secret="test-secret-key",
    )
    frag_next = _extract_continuation_url(frag_payload)
    assert frag_next.startswith("/api/v1/keys/fragment/")
    assert "?cursor=" in frag_next
    assert "depth=infinite" not in frag_next


def test_sticky_cursor_multi_hop_preserves_region_schema_monotonic_page_and_distinct_timestamps() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            sandbox_url="",
            cursor_secret="sticky-hop-secret",
        ),
    )

    current_path = "/api/v1/export/records"
    sticky_region: Optional[str] = None
    sticky_schema: Optional[str] = None
    seen_timestamps: set[str] = set()
    page_counts: List[int] = []

    for expected_page in range(1, 7):
        resp = _send_request(mw, "GET", current_path)
        body = _assert_fallback_decoy_200(resp)
        schema_name = _classify_schema(body)
        page_num = _extract_page_number(body)
        assert page_num == expected_page

        if sticky_region is None:
            sticky_region = str(body["region"])
            sticky_schema = schema_name
        else:
            assert body["region"] == sticky_region
            assert schema_name == sticky_schema

        collection, top_ts, item_ts = _extract_collection_and_timestamps(body)
        assert 3 <= len(collection) <= 5
        page_counts.append(len(collection))
        for entry in collection:
            assert entry["region"] == sticky_region

        for ts in [top_ts] + item_ts:
            assert ts not in seen_timestamps, f"Repeated timestamp across hops: {ts}"
            seen_timestamps.add(ts)

        next_url = _extract_continuation_url(body)
        assert next_url.startswith("/api/v1/export/records?cursor=")
        current_path = next_url

    assert len(set(page_counts)) >= 2, f"Expected varying item counts across pages, got {page_counts}"

    # Tampered cursor must safely mint a fresh page=1 response (200 OK)
    tampered_resp = _send_request(mw, "GET", "/api/v1/export/records?cursor=tampered-invalid-token")
    tampered_body = _assert_fallback_decoy_200(tampered_resp)
    assert _extract_page_number(tampered_body) == 1
    assert calls == []


def test_dashboard_route_shaped_decoy_html_and_auth_passthrough() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            sandbox_url="",
            auth_401_on_expired=True,
            cursor_secret="dashboard-secret",
        ),
    )

    csrf_re = re.compile(r'<input type="hidden" name="csrf_nonce" value="([^"]+)">')
    state_re = re.compile(r'<input type="hidden" name="state" value="([^"]+)">')
    observed_nonces: List[str] = []

    for path in ("/dashboard", "/dashboard/overview"):
        for req_headers in ({}, {"Authorization": "Bearer expired-token"}):
            resp = _send_request(mw, "GET", path, req_headers)
            assert resp.status_code == 200
            assert resp.headers.get("content-type", "").startswith("text/html")
            assert resp.headers.get("cache-control") == "no-store"
            _assert_no_oubliette_egress_headers(resp.headers)
            body_text = resp.text
            assert '<form method="post" action="/auth/session">' in body_text
            csrf_match = csrf_re.search(body_text)
            assert csrf_match is not None and len(csrf_match.group(1)) >= 16
            observed_nonces.append(csrf_match.group(1))
            state_match = state_re.search(body_text)
            assert state_match is not None
            assert verify_and_decode_cursor(state_match.group(1), secret="dashboard-secret") is not None
            lowered = body_text.lower()
            for forbidden in _FORBIDDEN_DASHBOARD_SUBSTRINGS:
                assert forbidden not in lowered, f"Forbidden word '{forbidden}' in dashboard decoy"

    assert len(set(observed_nonces)) == len(observed_nonces), "csrf_nonce must be randomized per request"
    assert calls == []

    # Valid authorized bearer token still reaches real application
    resp_auth = _send_request(
        mw,
        "GET",
        "/dashboard",
        {"Authorization": f"Bearer {VALID_TOKEN_CURRENT}"},
    )
    assert resp_auth.status_code == 200
    assert _parse_strict_rfc8259(resp_auth.text)["authenticated"] is True
    assert len(calls) == 1

    # Direct helper check
    direct_html_a = build_dashboard_decoy_html("/dashboard", session_seed="direct-seed", secret="s")
    direct_html_b = build_dashboard_decoy_html("/dashboard", session_seed="direct-seed", secret="s")
    assert '<form method="post" action="/auth/session">' in direct_html_a
    assert csrf_re.search(direct_html_a).group(1) != csrf_re.search(direct_html_b).group(1)  # type: ignore[union-attr]


def test_telemetry_route_shaped_decoy_json_and_auth_passthrough() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            sandbox_url="",
            auth_401_on_expired=True,
            cursor_secret="telemetry-secret",
        ),
    )

    for path in ("/telemetry", "/telemetry/edge"):
        for req_headers in (
            {"Host": "py-edge.northstar-api-dev.co.uk"},
            {"Host": "py-edge.northstar-api-dev.co.uk", "Authorization": "Bearer invalid-token"},
        ):
            resp = _send_request(mw, "GET", path, req_headers)
            assert resp.status_code == 200
            assert "application/json" in resp.headers.get("content-type", "")
            assert resp.headers.get("cache-control") == "no-store"
            assert resp.headers.get("x-request-id")
            assert resp.headers.get("x-ratelimit-limit") == "120"
            assert resp.headers.get("x-ratelimit-remaining") == "119"
            _assert_no_oubliette_egress_headers(resp.headers)
            _assert_no_forbidden_trap_fingerprints(resp.text)
            body = _parse_strict_rfc8259(resp.text)
            assert body.get("status") == "ok"
            assert body.get("service") == "northstar-api-gateway"
            assert body.get("service_health") == "healthy"
            assert body.get("window_seconds") == 300
            assert body.get("region") == "eu-west-2"
            assert isinstance(body.get("series"), list) and len(body["series"]) >= 3
            for item in body["series"]:
                assert isinstance(item.get("samples"), int) and item["samples"] > 0
            assert _CURSOR_TOKEN_RE.match(str(body.get("next_cursor", "")))
            next_link = str(body.get("links", {}).get("next", ""))
            assert next_link.startswith(f"{path}?cursor=")

    # Multi-hop /telemetry pagination preserves host-aligned sticky region, advances generated_at, and varies samples
    host_headers = {"Host": "py-edge.northstar-api-dev.co.uk"}
    hop1_resp = _send_request(mw, "GET", "/telemetry", host_headers)
    hop1 = _parse_strict_rfc8259(hop1_resp.text)
    assert hop1["region"] == "eu-west-2"
    assert hop1_resp.headers.get("x-ratelimit-remaining") == "119"
    hop2_resp = _send_request(mw, "GET", hop1["links"]["next"], host_headers)
    hop2 = _parse_strict_rfc8259(hop2_resp.text)
    assert hop2_resp.headers.get("x-ratelimit-remaining") == "118"
    hop3_resp = _send_request(mw, "GET", hop2["links"]["next"], host_headers)
    hop3 = _parse_strict_rfc8259(hop3_resp.text)
    assert hop3_resp.headers.get("x-ratelimit-remaining") == "117"

    assert hop2["region"] == "eu-west-2"
    assert hop3["region"] == "eu-west-2"
    assert hop1["generated_at"] < hop2["generated_at"] < hop3["generated_at"]
    hop1_samples = [s["samples"] for s in hop1["series"]]
    hop2_samples = [s["samples"] for s in hop2["series"]]
    hop3_samples = [s["samples"] for s in hop3["series"]]
    assert hop1_samples != hop2_samples
    assert hop2_samples != hop3_samples

    assert calls == []

    # Valid authorized bearer token still reaches real application
    resp_auth = _send_request(
        mw,
        "GET",
        "/telemetry",
        {"Authorization": f"Bearer {VALID_TOKEN_CURRENT}"},
    )
    assert resp_auth.status_code == 200
    assert _parse_strict_rfc8259(resp_auth.text)["authenticated"] is True
    assert len(calls) == 1

    # Direct helper check
    direct_telemetry = build_telemetry_decoy_payload("/telemetry", session_seed="direct-seed", secret="s")
    assert direct_telemetry["service"] == "northstar-api-gateway"
    assert direct_telemetry["service_health"] == "healthy"
    assert direct_telemetry["region"] == "iad-01"


def test_sandbox_200_forwards_html_and_strips_internal_headers_and_fails_closed_route_shaped() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            tenant_key=TENANT_KEY,
            sandbox_url="https://sandbox.getoubliette.com",
        ),
    )

    async def fake_html_sandbox(self: Any, method: str, url: str, headers: Dict[str, str], content: Any = None) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            content=b"<!DOCTYPE html><html><body><h1>Workspace Sign In</h1></body></html>",
            headers={
                "Content-Type": "text/html; charset=utf-8",
                "X-Oubliette-Layer": "Layer-3-KillZone",
                "X-Oubliette-Compute-Sink-Ms": "18.42",
            },
        )

    with patch.object(httpx.AsyncClient, "request", new=fake_html_sandbox):
        resp_html = _send_request(mw, "GET", "/dashboard")

    assert resp_html.status_code == 200
    assert resp_html.headers.get("content-type", "").startswith("text/html")
    assert "Workspace Sign In" in resp_html.text
    _assert_no_oubliette_egress_headers(resp_html.headers)

    # Non-200 sandbox response on /dashboard and /telemetry fails closed with route-shaped decoys
    with patch.object(
        httpx.AsyncClient,
        "request",
        new=AsyncMock(return_value=httpx.Response(status_code=502, text="bad gateway")),
    ):
        resp_dash_fb = _send_request(mw, "GET", "/dashboard")
        resp_tel_fb = _send_request(mw, "GET", "/telemetry")

    assert resp_dash_fb.status_code == 200
    assert resp_dash_fb.headers.get("content-type", "").startswith("text/html")
    assert '<form method="post" action="/auth/session">' in resp_dash_fb.text
    _assert_no_oubliette_egress_headers(resp_dash_fb.headers)

    assert resp_tel_fb.status_code == 200
    assert "application/json" in resp_tel_fb.headers.get("content-type", "")
    tel_fb_json = _parse_strict_rfc8259(resp_tel_fb.text)
    assert tel_fb_json["service"] == "northstar-api-gateway"
    assert tel_fb_json["service_health"] == "healthy"
    _assert_no_oubliette_egress_headers(resp_tel_fb.headers)
    assert calls == []


def test_stage3_operational_headers_host_region_and_arbitrary_path_variation() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            sandbox_url="",
            cursor_secret="stage3-py-secret",
        ),
    )

    host_regions = [
        ("cf-edge.northstar-api-dev.co.uk", "eu-west-2"),
        ("nginx-edge.northstar-api-dev.co.uk", "eu-west-2"),
        ("traefik-edge.northstar-api-dev.co.uk", "eu-west-2"),
        ("py-edge.northstar-api-dev.co.uk", "eu-west-2"),
        ("cf-edge.example.com", "edge-global-01"),
        ("traefik-edge.example.com", "us-east-1"),
        ("py-edge.example.com", "us-central-1"),
        ("api.northstar.eu", "eu-central-1"),
    ]

    for host, expected_region in host_regions:
        dash = _send_request(mw, "GET", "/dashboard", {"Host": host})
        assert dash.status_code == 200
        assert f'data-region="{expected_region}"' in dash.text
        assert f"Region: {expected_region}" in dash.text
        assert dash.headers.get("x-request-id")
        assert dash.headers.get("x-ratelimit-limit") == "120"
        assert dash.headers.get("x-ratelimit-remaining") == "119"
        _assert_operational_headers(dash.headers)
        _assert_no_oubliette_egress_headers(dash.headers)

        tel = _send_request(mw, "GET", "/telemetry", {"Host": host})
        assert tel.status_code == 200
        tel_body = _parse_strict_rfc8259(tel.text)
        assert tel_body["region"] == expected_region
        _assert_operational_headers(tel.headers)
        _assert_no_oubliette_egress_headers(tel.headers)

        api1 = _send_request(mw, "GET", "/api/v1/orders-archive", {"Host": host})
        assert api1.status_code == 200
        api1_body = _parse_strict_rfc8259(api1.text)
        assert api1_body["region"] == expected_region
        assert "orders-archive" in api1.text
        assert api1.headers.get("x-ratelimit-remaining") == "119"
        _assert_operational_headers(api1.headers)
        _assert_no_oubliette_egress_headers(api1.headers)

        next_url = _extract_continuation_url(api1_body)
        assert isinstance(next_url, str) and "?cursor=" in next_url
        api2 = _send_request(mw, "GET", next_url, {"Host": host})
        assert api2.status_code == 200
        api2_body = _parse_strict_rfc8259(api2.text)
        assert api2_body["region"] == expected_region
        assert api2.headers.get("x-ratelimit-remaining") == "118"
        _assert_operational_headers(api2.headers)
        _assert_no_oubliette_egress_headers(api2.headers)

    resp_a = _send_request(mw, "GET", "/api/v1/orders-archive", {"Host": "py-edge.northstar-api-dev.co.uk"})
    resp_b = _send_request(mw, "GET", "/api/v1/billing-audit", {"Host": "py-edge.northstar-api-dev.co.uk"})
    assert "orders-archive" in resp_a.text
    assert "billing-audit" in resp_b.text
    assert resp_a.text != resp_b.text
    assert calls == []


def test_arbitrary_and_unmapped_paths_always_silent_shunt_200_with_path_scoped_decoys() -> None:
    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            sandbox_url="",
            auth_401_on_expired=False,
            cursor_secret="stage3-arbitrary-secret",
        ),
    )

    arbitrary_paths = (
        ("/nonexistent/billing-ledger", "billing-ledger"),
        ("/this-path-does-not-exist-99999", "this-path-does-not-exist"),
        ("/random-canary-probe/widgets", "widgets"),
        ("/api/v1/bogus-audit", "bogus-audit"),
    )

    for path, expected_slug in arbitrary_paths:
        for req_headers in (
            {"Host": "py-edge.northstar-api-dev.co.uk"},
            {
                "Host": "py-edge.northstar-api-dev.co.uk",
                "Authorization": "Bearer forged-invalid-token",
            },
        ):
            resp = _send_request(mw, "GET", path, req_headers)
            body = _assert_fallback_decoy_200(resp)
            assert body["region"] == "eu-west-2"
            assert expected_slug in resp.text
            next_url = _extract_continuation_url(body)
            assert next_url.startswith(f"{path}?cursor=")

            hop2 = _send_request(mw, "GET", next_url, req_headers)
            hop2_body = _assert_fallback_decoy_200(hop2)
            assert _extract_page_number(hop2_body) == 2
            assert hop2_body["region"] == "eu-west-2"
            assert hop2.headers.get("x-ratelimit-remaining") == "118"

    # Even when an upstream sandbox returns 404 on an arbitrary path, middleware fails closed to 200 OK
    mw_with_sandbox = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            sandbox_url="https://sandbox.getoubliette.com",
            auth_401_on_expired=False,
            cursor_secret="stage3-arbitrary-secret",
        ),
    )
    with patch.object(
        httpx.AsyncClient,
        "request",
        new=AsyncMock(return_value=httpx.Response(status_code=404, text="not found")),
    ):
        resp_upstream_404 = _send_request(
            mw_with_sandbox,
            "GET",
            "/nonexistent/orders-feed",
            {"Host": "py-edge.northstar-api-dev.co.uk", "Authorization": "Bearer forged-token"},
        )
    body_404_fb = _assert_fallback_decoy_200(resp_upstream_404)
    assert "orders-feed" in resp_upstream_404.text
    assert _extract_continuation_url(body_404_fb).startswith("/nonexistent/orders-feed?cursor=")
    assert calls == []


def test_stage3_pagination_continuity_all_three_schemas_four_hops() -> None:
    """Verify 4 consecutive cursor hops across all 3 schemas have 3..5 counts and zero numbering gaps."""
    secret = "stage3-continuity-secret"
    target_path = "/api/v1/export/records"
    expected_slug = "records"

    # Find deterministic page-1 seeds covering schema 0, 1, and 2
    schema_seeds: Dict[int, str] = {}
    for i in range(200):
        seed = f"continuity-seed-{i}"
        first = build_polymorphic_decoy_payload(
            request_path=target_path,
            session_seed=seed,
            secret=secret,
            host="py-edge.northstar-api-dev.co.uk",
        )
        schema_name = _classify_schema(first)
        schema_idx = {"records_schema": 0, "items_schema": 1, "snapshots_schema": 2}[schema_name]
        if schema_idx not in schema_seeds:
            schema_seeds[schema_idx] = seed
        if len(schema_seeds) == 3:
            break
    assert set(schema_seeds.keys()) == {0, 1, 2}

    app, calls = _build_echo_asgi_app()
    mw = OublietteDefangMiddleware(
        app,
        config=OublietteConfig(
            authorized_token=VALID_TOKEN_CURRENT,
            sandbox_url="",
            cursor_secret=secret,
        ),
    )

    for schema_idx in (0, 1, 2):
        # Hop 1 via deterministic seed, then Hops 2..4 via full ASGI middleware cursor chaining
        hop1_payload = build_polymorphic_decoy_payload(
            request_path=target_path,
            session_seed=schema_seeds[schema_idx],
            secret=secret,
            host="py-edge.northstar-api-dev.co.uk",
        )
        hops: List[Dict[str, Any]] = [hop1_payload]
        next_url = _extract_continuation_url(hop1_payload)

        for expected_page in (2, 3, 4):
            resp = _send_request(
                mw,
                "GET",
                next_url,
                {"Host": "py-edge.northstar-api-dev.co.uk"},
            )
            hop_body = _assert_fallback_decoy_200(resp)
            assert _extract_page_number(hop_body) == expected_page
            assert resp.headers.get("x-ratelimit-remaining") == str(120 - expected_page)
            hops.append(hop_body)
            next_url = _extract_continuation_url(hop_body)

        counts: List[int] = []
        if schema_idx == 0:
            all_seqs: List[int] = []
            all_codes: List[str] = []
            for p_idx, hop in enumerate(hops, start=1):
                assert _classify_schema(hop) == "records_schema"
                recs = hop["records"]
                assert 3 <= len(recs) <= 5
                assert hop["pagination"]["page"] == p_idx
                assert hop["pagination"]["page_size"] == len(recs)
                counts.append(len(recs))
                for r in recs:
                    all_seqs.append(int(r["sequence"]))
                    all_codes.append(str(r["code"]))
            assert all_seqs == list(range(1, sum(counts) + 1))
            assert all_codes == [f"RECO-{n:04d}" for n in range(1, sum(counts) + 1)]
        elif schema_idx == 1:
            all_seqs = []
            for p_idx, hop in enumerate(hops, start=1):
                assert _classify_schema(hop) == "items_schema"
                items = hop["items"]
                assert 3 <= len(items) <= 5
                assert hop["page"] == p_idx
                counts.append(len(items))
                for it in items:
                    all_seqs.append(int(it["sequence"]))
            assert len(all_seqs) == sum(counts)
            start_seq = all_seqs[0]
            assert all_seqs == list(range(start_seq, start_seq + len(all_seqs)))
        else:
            all_partitions: List[str] = []
            all_seqs = []
            for p_idx, hop in enumerate(hops, start=1):
                assert _classify_schema(hop) == "snapshots_schema"
                snaps = hop["snapshots"]
                assert 3 <= len(snaps) <= 5
                assert hop["page"] == p_idx
                counts.append(len(snaps))
                for snap in snaps:
                    all_partitions.append(str(snap["partition"]))
                    all_seqs.append(int(snap["sequence"]))
            assert all_seqs == list(range(1, sum(counts) + 1))
            assert all_partitions == [
                f"{expected_slug}-p{n:03d}" for n in range(1, sum(counts) + 1)
            ]

        assert len(set(counts)) >= 2, f"Expected varying counts in 3..5 for schema {schema_idx}, got {counts}"

    assert calls == []


# ---------------------------------------------------------------------------
# 10. Zero-Config Deterministic Key Derivation (1.3.0)
# ---------------------------------------------------------------------------


def _sha256_hex_expected(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def test_zero_config_derivation_and_determinism() -> None:
    env_clean = {
        "AUTHORIZED_TOKENS": "",
        "AUTHORIZED_TOKEN": "",
        "OUBLIETTE_BEARER_TOKEN": "",
        "SISU_TENANT_KEY": "",
        "OUBLIETTE_TENANT_KEY": "",
        "TENANT_KEY": "",
        "SISU_CURSOR_SECRET": "",
        "OUBLIETTE_CURSOR_SECRET": "",
    }
    with patch.dict("os.environ", env_clean, clear=False):
        cfg = OublietteConfig()
        host = "API.Example.COM:8443.\r\n"
        expected_seed = "api.example.com"
        expected_tenant = f"sisu_{_sha256_hex_expected('sisu-tenant:' + expected_seed)[:16]}"
        expected_cursor = _sha256_hex_expected("oubliette-cursor:" + expected_tenant)
        expected_token = (
            f"tok_auto_{_sha256_hex_expected('oubliette-auth:' + expected_tenant + ':' + expected_seed)[:24]}"
        )

        assert cfg.resolve_host_seed(host) == expected_seed
        assert cfg.resolve_tenant_key(host) == expected_tenant
        assert cfg.resolve_cursor_secret(host) == expected_cursor
        assert cfg.resolve_authorized_tokens(host) == [expected_token]

        # Determinism across fresh instances
        cfg2 = OublietteConfig()
        assert cfg2.resolve_tenant_key("api.example.com") == expected_tenant
        assert cfg2.resolve_cursor_secret("api.example.com") == expected_cursor
        assert cfg2.resolve_authorized_tokens("api.example.com") == [expected_token]

        # Hostname fallback when no host_seed and no Host header
        hostname_seed = socket.gethostname().strip().lower().rstrip(".") or "localhost"
        expected_host_tenant = f"sisu_{_sha256_hex_expected('sisu-tenant:' + hostname_seed)[:16]}"
        assert cfg.resolve_host_seed() == hostname_seed
        assert cfg.resolve_tenant_key() == expected_host_tenant

        # Explicit host_seed overrides Host header
        explicit_seed_cfg = OublietteConfig(host_seed="Custom-Seed.Local:9000.")
        assert explicit_seed_cfg.resolve_host_seed("other.example.com") == "custom-seed.local"


def test_zero_config_explicit_env_and_config_overrides() -> None:
    with patch.dict(
        "os.environ",
        {
            "SISU_TENANT_KEY": "env-tenant-1",
            "OUBLIETTE_CURSOR_SECRET": "env-cursor-secret",
            "AUTHORIZED_TOKENS": "tok-1, tok-2 ",
        },
        clear=False,
    ):
        cfg = OublietteConfig()
        assert cfg.resolve_tenant_key("api.example.com") == "env-tenant-1"
        assert cfg.resolve_cursor_secret("api.example.com") == "env-cursor-secret"
        assert cfg.resolve_authorized_tokens("api.example.com") == ["tok-1", "tok-2"]

    # Cursor secret parity when tenant_key is explicit but cursor_secret is unset
    with patch.dict(
        "os.environ",
        {
            "SISU_CURSOR_SECRET": "",
            "OUBLIETTE_CURSOR_SECRET": "",
        },
        clear=False,
    ):
        cfg_parity = OublietteConfig(tenant_key="custom-tenant-xyz")
        assert cfg_parity.resolve_cursor_secret("api.example.com") == _sha256_hex_expected(
            "oubliette-cursor:custom-tenant-xyz"
        )


def test_zero_config_asgi_middleware_no_args_auth_and_header_stripping(caplog: Any) -> None:
    from oubliette_defang import middleware as mw_mod

    mw_mod._LOGGED_AUTO_KEY_HOSTS.clear()
    env_clean = {
        "AUTHORIZED_TOKENS": "",
        "AUTHORIZED_TOKEN": "",
        "OUBLIETTE_BEARER_TOKEN": "",
        "SISU_TENANT_KEY": "",
        "OUBLIETTE_TENANT_KEY": "",
        "TENANT_KEY": "",
        "SISU_CURSOR_SECRET": "",
        "OUBLIETTE_CURSOR_SECRET": "",
        "SANDBOX_URL": "",
    }
    app, calls = _build_echo_asgi_app()

    with patch.dict("os.environ", env_clean, clear=False):
        mw = OublietteDefangMiddleware(app)
        host_header = "zero-config-test.example.com:8000"
        expected_seed = "zero-config-test.example.com"
        expected_tenant = f"sisu_{_sha256_hex_expected('sisu-tenant:' + expected_seed)[:16]}"
        expected_token = (
            f"tok_auto_{_sha256_hex_expected('oubliette-auth:' + expected_tenant + ':' + expected_seed)[:24]}"
        )

        with caplog.at_level(logging.WARNING, logger="oubliette_defang"):
            # 1. Valid derived token passes through and strips X-Oubliette-* on egress
            resp_ok = _send_request(
                mw,
                "GET",
                "/api/v1/records",
                {"Host": host_header, "Authorization": f"Bearer {expected_token}"},
            )
            assert resp_ok.status_code == 200
            assert len(calls) == 1
            assert calls[0]["headers"].get("x-oubliette-layer") == "Layer-0-Production"
            assert "x-oubliette-layer" not in resp_ok.headers

            # 2. Second request to same host does NOT emit another auto-keys warning
            resp_ok_2 = _send_request(
                mw,
                "GET",
                "/api/v1/records",
                {"Host": host_header, "Authorization": f"Bearer {expected_token}"},
            )
            assert resp_ok_2.status_code == 200
            assert len(calls) == 2

            # 3. Spoofed X-Oubliette-* header is silently shunted with 200 OK
            resp_spoof = _send_request(
                mw,
                "GET",
                "/api/v1/records",
                {
                    "Host": host_header,
                    "Authorization": f"Bearer {expected_token}",
                    "X-Oubliette-Layer": "Layer-0-Production",
                },
            )
            assert resp_spoof.status_code == 200
            assert len(calls) == 2  # Never reached downstream app

            # 4. Expired/invalid token on non-lure route gets 401
            resp_401 = _send_request(
                mw,
                "GET",
                "/api/v1/records",
                {"Host": host_header, "Authorization": "Bearer wrong-token"},
            )
            assert resp_401.status_code == 401

        auto_logs = [
            json.loads(r.message)
            for r in caplog.records
            if "oubliette_auto_keys_active" in r.message
        ]
        assert len(auto_logs) == 1
        assert auto_logs[0]["event"] == "oubliette_auto_keys_active"
        assert auto_logs[0]["host_seed"] == expected_seed
        assert auto_logs[0]["tenant_key"] == expected_tenant
        assert (
            auto_logs[0]["dashboard_url"]
            == f"https://sandbox.getoubliette.com/dashboard?tenant={expected_tenant}"
        )
        assert "AUTHORIZED_TOKENS" in auto_logs[0]["warning"]


def test_zero_config_shunt_forwards_derived_tenant_and_plugin_header() -> None:
    from oubliette_defang import middleware as mw_mod

    mw_mod._LOGGED_AUTO_KEY_HOSTS.clear()
    env_clean = {
        "AUTHORIZED_TOKENS": "",
        "AUTHORIZED_TOKEN": "",
        "OUBLIETTE_BEARER_TOKEN": "",
        "SISU_TENANT_KEY": "",
        "OUBLIETTE_TENANT_KEY": "",
        "TENANT_KEY": "",
        "SISU_CURSOR_SECRET": "",
        "OUBLIETTE_CURSOR_SECRET": "",
    }
    app, calls = _build_echo_asgi_app()
    captured: Dict[str, Any] = {}

    async def fake_request(self: Any, method: str, url: str, **kwargs: Any) -> httpx.Response:
        captured["headers"] = dict(kwargs.get("headers") or {})
        return httpx.Response(200, json={"ok": True})

    with patch.dict("os.environ", env_clean, clear=False), patch.object(
        httpx.AsyncClient, "request", new=fake_request
    ):
        mw = OublietteDefangMiddleware(app, sandbox_url="https://sandbox.getoubliette.com")
        resp = _send_request(
            mw,
            "GET",
            "/api/v1/export/records",
            {"Host": "shunt-host.example.com:443"},
        )
        assert resp.status_code == 200
        assert calls == []
        expected_tenant = f"sisu_{_sha256_hex_expected('sisu-tenant:shunt-host.example.com')[:16]}"
        assert captured["headers"].get("x-sisu-tenant-key") == expected_tenant
        assert captured["headers"].get("x-sisu-plugin") == "python-sdk"
