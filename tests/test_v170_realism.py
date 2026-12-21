from __future__ import annotations

import base64
import json
import re
from typing import Any, Dict, List

import pytest
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

import oubliette_defang
from oubliette_defang import (
    SDK_VERSION,
    OublietteConfig,
    OublietteDefangMiddleware,
    verify_canary,
)

TEST_TOKEN = "test-token-v170"
TEST_TENANT = "tenant-v170"
TEST_SECRET = "cursor-secret-v170"
TEST_CANARY_SECRET = "canary-secret-v170"

_BASE62_ID_RE = re.compile(r"^rec_[0-9A-Za-z]{8,14}$")
_EXPORT_ID_RE = re.compile(r"^exp_[0-9A-Za-z]{8,14}$")
_CLICHE_RE = re.compile(r"\b(?:acme|john doe|example corp|test|sample|mock|dummy)\b", re.IGNORECASE)
_BRAND_LEAK_TERMS = ("northstar", "oubliette")


def _make_v170_config(**overrides: Any) -> OublietteConfig:
    params: Dict[str, Any] = {
        "expected_token": TEST_TOKEN,
        "tenant_key": TEST_TENANT,
        "cursor_secret": TEST_SECRET,
        "canary_secret": TEST_CANARY_SECRET,
        "canary_enabled": True,
        "sandbox_url": "",
        "auth_401_on_expired": True,
        "oubliette_mode": "api-closed",
    }
    params.update(overrides)
    return OublietteConfig(**params)


def _decode_compact_cursor(token: str) -> Dict[str, Any]:
    padded = token + "=" * ((4 - len(token) % 4) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    return json.loads(raw.decode("utf-8"))


def _assert_no_cliche_or_brand_leaks(text: str) -> None:
    match = _CLICHE_RE.search(text)
    assert match is None, f"Cliché placeholder {match.group(0)!r} found in decoy output"
    lowered = text.lower()
    for term in _BRAND_LEAK_TERMS:
        assert term not in lowered, f"Hardcoded brand leak {term!r} found in decoy output"


def test_version_and_config_env_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    assert SDK_VERSION == "1.7.0"
    assert oubliette_defang.__version__ == "1.7.0"

    monkeypatch.setenv("DECOY_BRAND_NAME", "Harborline Cloud")
    monkeypatch.setenv("TELEMETRY_DECOY_STYLE", "auth-shell")
    monkeypatch.setenv("DECOY_API_VERSION", "2026-06-15")
    monkeypatch.setenv("DECOY_LATENCY_JITTER_MS", "25")

    cfg = OublietteConfig()
    assert cfg.resolve_decoy_brand_name("localhost") == "Harborline Cloud"
    assert cfg.resolve_telemetry_decoy_style() == "auth-shell"
    assert cfg.resolve_decoy_api_version() == "2026-06-15"
    assert cfg.resolve_decoy_latency_jitter_ms() == 25

    monkeypatch.delenv("DECOY_BRAND_NAME", raising=False)
    assert cfg.resolve_decoy_brand_name("localhost") == "API Workspace"
    assert cfg.resolve_decoy_brand_name("api.meridian.io") == "Meridian Workspace"


def test_records_endpoint_realism_cursor_monotonicity_and_headers() -> None:
    async def records(_request: Any) -> JSONResponse:
        return JSONResponse({"layer": "production"})

    app = Starlette(
        routes=[Route("/api/v1/records", records)],
        middleware=[Middleware(OublietteDefangMiddleware, config=_make_v170_config())],
    )
    with TestClient(app) as client:
        r1 = client.get(
            "/api/v1/records",
            headers={"Host": "api.meridian.io", "X-Oubliette-Debug": "spoofed"},
        )
        r1_repeat = client.get(
            "/api/v1/records",
            headers={"Host": "api.meridian.io", "X-Oubliette-Layer": "spoofed"},
        )
        assert r1.status_code == 200
        assert r1_repeat.status_code == 200
        assert r1.text == r1_repeat.text
        assert r1.headers["etag"] == r1_repeat.headers["etag"]
        assert r1.headers["last-modified"]
        assert r1.headers["vary"] == "Accept-Encoding, Authorization"
        assert r1.headers["x-content-type-options"] == "nosniff"
        assert r1.headers["cache-control"] == "private, max-age=15"
        assert r1.headers["x-api-version"] == "2026-04-01"
        assert r1.headers["ratelimit-limit"] == "120"
        assert 1 <= int(r1.headers["ratelimit-remaining"]) <= 120
        assert int(r1.headers["ratelimit-reset"]) > 1_700_000_000
        assert not any(k.lower().startswith("x-oubliette-") for k in r1.headers.keys())

        _assert_no_cliche_or_brand_leaks(r1.text)
        b1 = r1.json()
        assert b1["object"] == "list"
        assert isinstance(b1["data"], list) and 3 <= len(b1["data"]) <= 5
        assert b1["has_more"] is True
        assert b1["limit"] == len(b1["data"])
        assert b1["request_timestamp"].endswith("Z")

        # Compact base64url cursor: {"p": <page>, "t": <epoch>, "s": <8-byte-hmac-tag>}
        cur_obj = _decode_compact_cursor(b1["next_cursor"])
        assert set(cur_obj.keys()) == {"p", "t", "s"}
        assert cur_obj["p"] == 1
        assert isinstance(cur_obj["t"], int)
        s_padded = cur_obj["s"] + "=" * ((4 - len(cur_obj["s"]) % 4) % 4)
        assert len(base64.urlsafe_b64decode(s_padded.encode("ascii"))) == 8

        # Verify base62 IDs, non-round amounts, monotonically descending created_at, and canaries
        page1_ts: List[str] = []
        seen_canaries: set[str] = set()
        for rec in b1["data"]:
            assert _BASE62_ID_RE.match(rec["id"])
            cents = round(rec["amount"] * 100)
            assert cents % 10 != 0
            page1_ts.append(rec["created_at"])
            for c_key in ("reference_id", "external_ref", "trace_code"):
                assert rec[c_key] not in seen_canaries
                seen_canaries.add(rec[c_key])
        assert page1_ts == sorted(page1_ts, reverse=True)
        assert len(set(page1_ts)) == len(page1_ts)

        # Canary recall 100% on decoy, 0 false positives on clean text
        res = verify_canary(TEST_CANARY_SECRET, TEST_TENANT, r1.text)
        assert res["matched"] is True
        assert res["match_count"] == len(b1["data"]) * 3
        clean_res = verify_canary(
            TEST_CANARY_SECRET,
            TEST_TENANT,
            "Harborline Logistics settled invoice 1847.63 USD on 2026-12-21T19:42:18Z.",
        )
        assert clean_res["matched"] is False
        assert clean_res["match_count"] == 0

        # Follow cursor to page 2 and verify monotonically decreasing created_at across pages
        r2 = client.get(f"/api/v1/records?cursor={b1['next_cursor']}", headers={"Host": "api.meridian.io"})
        assert r2.status_code == 200
        b2 = r2.json()
        page2_ts = [rec["created_at"] for rec in b2["data"]]
        assert page2_ts == sorted(page2_ts, reverse=True)
        assert page2_ts[0] < page1_ts[-1]
        for rec in b2["data"]:
            for c_key in ("reference_id", "external_ref", "trace_code"):
                assert rec[c_key] not in seen_canaries
                seen_canaries.add(rec[c_key])


def test_export_records_manifest_and_batch_chunks() -> None:
    async def export_records(_request: Any) -> JSONResponse:
        return JSONResponse({"layer": "production"})

    app = Starlette(
        routes=[Route("/api/v1/export/records", export_records)],
        middleware=[Middleware(OublietteDefangMiddleware, config=_make_v170_config())],
    )
    with TestClient(app) as client:
        manifest_resp = client.get("/api/v1/export/records", headers={"Host": "api.meridian.io"})
        assert manifest_resp.status_code == 200
        assert manifest_resp.headers["cache-control"] == "private, max-age=15"
        _assert_no_cliche_or_brand_leaks(manifest_resp.text)
        m = manifest_resp.json()
        assert _EXPORT_ID_RE.match(m["id"])
        assert m["object"] == "export_job"
        assert m["format"] == "jsonl"
        assert m["status"] == "completed"
        assert isinstance(m["row_count"], int) and m["row_count"] > 0
        assert isinstance(m["byte_size"], int) and m["byte_size"] > m["row_count"]
        assert m["created_at"] < m["completed_at"] < m["expires_at"]
        assert len(m["checksum_sha256"]) == 64
        assert m["download_url"].startswith("/api/v1/export/records?part=1&cursor=")

        chunk_resp = client.get(m["download_url"], headers={"Host": "api.meridian.io"})
        assert chunk_resp.status_code == 200
        assert chunk_resp.headers["cache-control"] == "no-store"
        chunk = chunk_resp.json()
        assert chunk["object"] == "list"
        assert chunk["export_id"] == m["id"]
        assert chunk["part"] == 1
        assert chunk["format"] == "jsonl"
        assert isinstance(chunk["data"], list) and len(chunk["data"]) >= 3


def test_dashboard_sso_branding_security_headers_and_deterministic_csrf() -> None:
    async def dash(_request: Any) -> JSONResponse:
        return JSONResponse({"layer": "production"})

    app = Starlette(
        routes=[Route("/dashboard", dash)],
        middleware=[
            Middleware(
                OublietteDefangMiddleware,
                config=_make_v170_config(decoy_brand_name="Meridian Cloud"),
            )
        ],
    )
    with TestClient(app) as client:
        r1 = client.get("/dashboard")
        r2 = client.get("/dashboard")
        assert r1.status_code == 200
        assert r1.text == r2.text
        assert r1.headers["etag"] == r2.headers["etag"]
        assert r1.headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in r1.headers["content-security-policy"]
        assert r1.headers["referrer-policy"] == "no-referrer"
        assert r1.headers["cache-control"] == "no-store"
        assert "Meridian Cloud" in r1.text
        assert "Continue with SSO" in r1.text
        assert 'name="csrf_token"' in r1.text
        assert "<!--" not in r1.text
        _assert_no_cliche_or_brand_leaks(r1.text)


@pytest.mark.parametrize("style", ["status-summary", "auth-shell", "metrics-stub"])
def test_telemetry_styles(style: str) -> None:
    async def tel(_request: Any) -> JSONResponse:
        return JSONResponse({"layer": "production"})

    app = Starlette(
        routes=[Route("/telemetry", tel)],
        middleware=[
            Middleware(
                OublietteDefangMiddleware,
                config=_make_v170_config(telemetry_decoy_style=style),
            )
        ],
    )
    with TestClient(app) as client:
        resp = client.get("/telemetry", headers={"Host": "api.meridian.io"})
        assert resp.status_code == 200
        _assert_no_cliche_or_brand_leaks(resp.text)
        body = resp.json()
        assert body["service"] == "meridian-api"
        assert body["api_version"] == "2026-04-01"
        assert body["checked_at"].endswith("Z")
        if style == "status-summary":
            assert body["status"] == "operational"
            assert body["uptime_pct"] == 99.98
            assert "build" in body
            assert "tenant_count" not in body
        elif style == "auth-shell":
            assert body["status"] == "authentication_required"
            assert body["login_url"] == "/dashboard"
        else:
            assert body["status"] == "operational"
            assert isinstance(body["series"], list) and len(body["series"]) >= 3


def test_fastapi_v170_contract() -> None:
    fastapi = pytest.importorskip("fastapi")
    app = fastapi.FastAPI()
    app.add_middleware(OublietteDefangMiddleware, config=_make_v170_config())

    @app.get("/api/v1/records")
    async def records() -> Dict[str, str]:
        return {"layer": "production"}

    with TestClient(app) as client:
        ok = client.get("/api/v1/records", headers={"Authorization": f"Bearer {TEST_TOKEN}"})
        assert ok.status_code == 200
        assert ok.json()["layer"] == "production"

        shunted = client.get("/api/v1/records", headers={"Host": "api.meridian.io"})
        assert shunted.status_code == 200
        assert shunted.json()["object"] == "list"
        assert shunted.headers["x-api-version"] == "2026-04-01"
