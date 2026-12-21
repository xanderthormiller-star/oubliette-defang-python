from __future__ import annotations

import json
import math
from typing import Any, Dict, List

import httpx
import pytest
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from oubliette_defang import (
    SDK_VERSION,
    OublietteConfig,
    OublietteDefangMiddleware,
    verify_canary,
)
from oubliette_defang.canary import main as canary_cli_main

TEST_TOKEN = "test-token-v160"
TEST_TENANT = "tenant-v160"
TEST_SECRET = "cursor-secret-v160"
TEST_CANARY_SECRET = "canary-secret-v160"


def _assert_clean_rfc8259(payload: Any) -> str:
    raw = json.dumps(payload, allow_nan=False)
    lowered = raw.lower()
    for bad in ("nan", "infinity", "paradox", "rgp_data_matrix", "pqc_4096", "depth=infinite"):
        assert bad not in lowered, f"Forbidden token {bad!r} found"
    return raw


def _make_v160_config(
    schema_profile: str = "generic-api",
    canary_enabled: bool = True,
) -> OublietteConfig:
    return OublietteConfig(
        expected_token=TEST_TOKEN,
        tenant_key=TEST_TENANT,
        cursor_secret=TEST_SECRET,
        canary_secret=TEST_CANARY_SECRET,
        canary_enabled=canary_enabled,
        schema_profile=schema_profile,
        sandbox_url="",
        auth_401_on_expired=True,
        oubliette_mode="api-closed",
    )


def test_sdk_version_is_160() -> None:
    assert SDK_VERSION == "1.6.0"


@pytest.mark.parametrize(
    "profile,expected_key",
    [
        ("generic-api", "records"),
        ("catalog", "items"),
        ("ledger", "entries"),
        ("metrics-series", "series"),
    ],
)
def test_schema_profiles_and_cursor_coherence(profile: str, expected_key: str) -> None:
    async def records(_request: Any) -> JSONResponse:
        return JSONResponse({"layer": "production"})

    app = Starlette(
        routes=[Route("/api/v1/records", records)],
        middleware=[Middleware(OublietteDefangMiddleware, config=_make_v160_config(schema_profile=profile))],
    )
    with TestClient(app) as client:
        r1 = client.get("/api/v1/records")
        assert r1.status_code == 200
        b1 = r1.json()
        _assert_clean_rfc8259(b1)
        assert b1["schema_profile"] == profile
        assert expected_key in b1
        assert b1["pagination"]["page"] == 1
        next_tok = b1["pagination"]["next_page_token"]

        # Verify provenance canaries embedded in records
        res = verify_canary(TEST_CANARY_SECRET, TEST_TENANT, json.dumps(b1))
        assert res["matched"] is True
        assert res["match_count"] >= 2
        assert math.isclose(res["false_positive_bound"], 2.0 ** -48)

        # Follow cursor to page 2
        r2 = client.get(f"/api/v1/records?cursor={next_tok}")
        assert r2.status_code == 200
        b2 = r2.json()
        _assert_clean_rfc8259(b2)
        assert b2["schema_profile"] == profile
        assert b2["pagination"]["page"] == 2
        assert b2["pagination"]["next_page_token"] != next_tok


def test_canary_disabled_and_cli_entrypoint(tmp_path: Any, capsys: pytest.CaptureFixture[str]) -> None:
    async def records(_request: Any) -> JSONResponse:
        return JSONResponse({"layer": "production"})

    app_disabled = Starlette(
        routes=[Route("/api/v1/records", records)],
        middleware=[Middleware(OublietteDefangMiddleware, config=_make_v160_config(canary_enabled=False))],
    )
    with TestClient(app_disabled) as client:
        resp = client.get("/api/v1/records")
        assert resp.status_code == 200
        res = verify_canary(TEST_CANARY_SECRET, TEST_TENANT, resp.text)
        assert res["matched"] is False

    app_enabled = Starlette(
        routes=[Route("/api/v1/records", records)],
        middleware=[Middleware(OublietteDefangMiddleware, config=_make_v160_config(canary_enabled=True))],
    )
    with TestClient(app_enabled) as client:
        resp = client.get("/api/v1/records")
        corpus_file = tmp_path / "corpus.json"
        corpus_file.write_text(resp.text, encoding="utf-8")

    exit_ok = canary_cli_main(
        ["--tenant-id", TEST_TENANT, "--secret", TEST_CANARY_SECRET, "--file", str(corpus_file)]
    )
    assert exit_ok == 0
    out = json.loads(capsys.readouterr().out)
    assert out["matched"] is True

    exit_miss = canary_cli_main(
        ["--tenant-id", "other-tenant", "--secret", TEST_CANARY_SECRET, "--text", "clean text"]
    )
    assert exit_miss == 1


def test_remote_forwarding_includes_schema_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_headers: List[Dict[str, str]] = []

    async def fake_request(self: Any, method: str, url: str, headers: Dict[str, str], content: Any = None) -> httpx.Response:
        _ = (self, method, url, content)
        captured_headers.append(dict(headers))
        return httpx.Response(200, json={"status": "ok", "records": []})

    monkeypatch.setattr(httpx.AsyncClient, "request", fake_request)

    async def records(_request: Any) -> JSONResponse:
        return JSONResponse({"layer": "production"})

    cfg = OublietteConfig(
        expected_token=TEST_TOKEN,
        tenant_key=TEST_TENANT,
        cursor_secret=TEST_SECRET,
        sandbox_url="https://sandbox.getoubliette.com",
        decoy_execution="remote",
        schema_profile="ledger",
        oubliette_mode="api-closed",
    )
    app = Starlette(
        routes=[Route("/api/v1/records", records)],
        middleware=[Middleware(OublietteDefangMiddleware, config=cfg)],
    )
    with TestClient(app) as client:
        resp = client.get("/api/v1/records")
        assert resp.status_code == 200
        assert captured_headers
        assert captured_headers[0].get("x-sisu-schema-profile") == "ledger"


def test_fastapi_v160_contract() -> None:
    fastapi = pytest.importorskip("fastapi")
    app = fastapi.FastAPI()
    app.add_middleware(OublietteDefangMiddleware, config=_make_v160_config(schema_profile="catalog"))

    @app.get("/api/v1/catalog")
    async def catalog() -> Dict[str, str]:
        return {"layer": "production"}

    with TestClient(app) as client:
        ok = client.get("/api/v1/catalog", headers={"Authorization": f"Bearer {TEST_TOKEN}"})
        assert ok.status_code == 200
        assert ok.json()["layer"] == "production"

        shunted = client.get("/api/v1/catalog")
        assert shunted.status_code == 200
        assert shunted.json()["schema_profile"] == "catalog"
        assert "items" in shunted.json()


def test_litestar_v160_contract() -> None:
    litestar = pytest.importorskip("litestar")

    @litestar.get("/api/v1/ledger")
    async def ledger() -> Dict[str, str]:
        return {"layer": "production"}

    app = OublietteDefangMiddleware(
        litestar.Litestar(route_handlers=[ledger]),
        config=_make_v160_config(schema_profile="ledger"),
    )
    with TestClient(app) as client:
        shunted = client.get("/api/v1/ledger")
        assert shunted.status_code == 200
        assert shunted.json()["schema_profile"] == "ledger"
        assert "entries" in shunted.json()


def test_django_asgi_v160_contract() -> None:
    pytest.importorskip("django")
    from django.conf import settings
    from django.core.asgi import get_asgi_application
    from django.http import JsonResponse as DjangoJsonResponse
    from django.urls import path

    if not settings.configured:
        settings.configure(
            DEBUG=False,
            SECRET_KEY="test-django-v160-secret",
            ROOT_URLCONF=__name__,
            ALLOWED_HOSTS=["*"],
        )

    def _metrics_view(_request: Any) -> DjangoJsonResponse:
        return DjangoJsonResponse({"layer": "production"})

    globals()["urlpatterns"] = [path("api/v1/metrics", _metrics_view)]
    app = OublietteDefangMiddleware(
        get_asgi_application(),
        config=_make_v160_config(schema_profile="metrics-series"),
    )
    with TestClient(app) as client:
        shunted = client.get("/api/v1/metrics")
        assert shunted.status_code == 200
        assert shunted.json()["schema_profile"] == "metrics-series"
        assert "series" in shunted.json()
