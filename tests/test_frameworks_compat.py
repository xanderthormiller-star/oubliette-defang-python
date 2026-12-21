from __future__ import annotations

import asyncio
from typing import Any, Dict, List

import httpx
import pytest
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from oubliette_defang import OublietteConfig, OublietteDefangMiddleware

TEST_TOKEN = "test-token-only"
TEST_TENANT = "test-tenant-key"
TEST_SECRET = "test-cursor-secret"


def _make_config(oubliette_mode: str = "api-closed") -> OublietteConfig:
    return OublietteConfig(
        expected_token=TEST_TOKEN,
        tenant_key=TEST_TENANT,
        cursor_secret=TEST_SECRET,
        sandbox_url="",
        auth_401_on_expired=True,
        oubliette_mode=oubliette_mode,
    )


def _assert_framework_contract(client: TestClient) -> None:
    health = client.get("/health")
    assert health.status_code == 200

    approved = client.get(
        "/api/v1/records",
        headers={"Authorization": f"Bearer {TEST_TOKEN}"},
    )
    assert approved.status_code == 200
    assert approved.json()["layer"] == "production"
    assert "x-oubliette-layer" not in {k.lower() for k in approved.headers.keys()}

    expired = client.get(
        "/api/v1/records",
        headers={"Authorization": "Bearer expired-token"},
    )
    assert expired.status_code == 401
    assert "Bearer" in expired.headers.get("www-authenticate", "")

    rogue = client.get("/api/v1/records")
    assert rogue.status_code == 200
    body = rogue.json()
    assert (
        "records" in body
        or "items" in body
        or "snapshots" in body
        or "entries" in body
        or "events" in body
        or "data" in body
    )


def test_starlette_compatibility() -> None:
    async def health(_request: Any) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    async def records(_request: Any) -> JSONResponse:
        return JSONResponse({"layer": "production"})

    app = Starlette(
        routes=[
            Route("/health", health),
            Route("/api/v1/records", records),
        ],
        middleware=[Middleware(OublietteDefangMiddleware, config=_make_config())],
    )
    with TestClient(app) as client:
        _assert_framework_contract(client)


def test_fastapi_compatibility() -> None:
    fastapi = pytest.importorskip("fastapi")
    app = fastapi.FastAPI()
    app.add_middleware(OublietteDefangMiddleware, config=_make_config())

    @app.get("/health")
    async def health() -> Dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/records")
    async def records() -> Dict[str, str]:
        return {"layer": "production"}

    with TestClient(app) as client:
        _assert_framework_contract(client)


def test_litestar_compatibility() -> None:
    litestar = pytest.importorskip("litestar")

    @litestar.get("/health")
    async def health() -> Dict[str, str]:
        return {"status": "ok"}

    @litestar.get("/api/v1/records")
    async def records() -> Dict[str, str]:
        return {"layer": "production"}

    app = OublietteDefangMiddleware(
        litestar.Litestar(route_handlers=[health, records]),
        config=_make_config(),
    )
    with TestClient(app) as client:
        _assert_framework_contract(client)


def test_django_asgi_compatibility() -> None:
    django = pytest.importorskip("django")
    from django.conf import settings
    from django.core.asgi import get_asgi_application
    from django.http import JsonResponse as DjangoJsonResponse
    from django.urls import path

    if not settings.configured:
        settings.configure(
            SECRET_KEY="test-django-secret-key",
            ROOT_URLCONF=__name__,
            ALLOWED_HOSTS=["*"],
        )
        django.setup()

    def health(_request: Any) -> DjangoJsonResponse:
        return DjangoJsonResponse({"status": "ok"})

    def records(_request: Any) -> DjangoJsonResponse:
        return DjangoJsonResponse({"layer": "production"})

    globals()["urlpatterns"] = [
        path("health", health),
        path("api/v1/records", records),
    ]

    asgi_app = OublietteDefangMiddleware(get_asgi_application(), config=_make_config())

    async def run_checks() -> None:
        transport = httpx.ASGITransport(app=asgi_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            health_resp = await client.get("/health")
            assert health_resp.status_code == 200

            approved = await client.get(
                "/api/v1/records",
                headers={"Authorization": f"Bearer {TEST_TOKEN}"},
            )
            assert approved.status_code == 200
            assert approved.json()["layer"] == "production"
            assert "x-oubliette-layer" not in {k.lower() for k in approved.headers.keys()}

            expired = await client.get(
                "/api/v1/records",
                headers={"Authorization": "Bearer expired-token"},
            )
            assert expired.status_code == 401
            assert "Bearer" in expired.headers.get("www-authenticate", "")

            rogue = await client.get("/api/v1/records")
            assert rogue.status_code == 200
            body = rogue.json()
            assert "records" in body or "items" in body or "snapshots" in body

    asyncio.run(run_checks())


def test_raw_asgi_scope_compatibility() -> None:
    async def raw_asgi_app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
        assert scope["type"] == "http"
        path = scope["path"]
        payload = b'{"status":"ok"}' if path == "/health" else b'{"layer":"production"}'
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": payload})

    wrapped = OublietteDefangMiddleware(raw_asgi_app, config=_make_config())

    async def invoke(path: str, headers: List[tuple[bytes, bytes]]) -> httpx.Response:
        transport = httpx.ASGITransport(app=wrapped)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.get(path, headers=[(k.decode(), v.decode()) for k, v in headers])

    health_resp = asyncio.run(invoke("/health", []))
    assert health_resp.status_code == 200

    ok_resp = asyncio.run(invoke("/api/v1/records", [(b"authorization", f"Bearer {TEST_TOKEN}".encode())]))
    assert ok_resp.status_code == 200
    assert ok_resp.json()["layer"] == "production"

    expired_resp = asyncio.run(invoke("/api/v1/records", [(b"authorization", b"Bearer invalid")]))
    assert expired_resp.status_code == 401

    rogue_resp = asyncio.run(invoke("/api/v1/records", []))
    assert rogue_resp.status_code == 200
