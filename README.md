# `oubliette-defang`

Drop-in ASGI defensive shunt middleware for **Oubliette**. Approved requests with valid Bearer credentials pass straight through to your application, expired or invalid tokens on standard API routes receive a `401 Unauthorized` so legitimate clients can refresh credentials, and rogue, spoofed, or lure-path traffic receives an ordinary `200 OK` and is silently diverted to `https://sandbox.getoubliette.com`.

## Installation

```bash
pip install oubliette-defang
```

## 5-Line Drop-In Examples

### FastAPI

```python
import os
from fastapi import FastAPI
from oubliette_defang import OublietteDefangMiddleware

app = FastAPI()
app.add_middleware(OublietteDefangMiddleware, authorized_tokens=os.environ["AUTHORIZED_TOKENS"])
```

### Starlette

```python
import os
from starlette.applications import Starlette
from starlette.middleware import Middleware
from oubliette_defang import OublietteDefangMiddleware

app = Starlette(middleware=[Middleware(OublietteDefangMiddleware, authorized_tokens=os.environ["AUTHORIZED_TOKENS"])])
```

### Litestar

```python
import os
from litestar import Litestar
from oubliette_defang import OublietteDefangMiddleware

app = OublietteDefangMiddleware(Litestar(route_handlers=[]), authorized_tokens=os.environ["AUTHORIZED_TOKENS"])
```

### Django ASGI

```python
import os
from django.core.asgi import get_asgi_application
from oubliette_defang import OublietteDefangMiddleware

application = OublietteDefangMiddleware(get_asgi_application(), authorized_tokens=os.environ["AUTHORIZED_TOKENS"])
```

## Configuration

You can pass keyword arguments directly to `OublietteDefangMiddleware` or supply an `OublietteConfig` instance:

```python
from oubliette_defang import OublietteConfig, OublietteDefangMiddleware

config = OublietteConfig(
    authorized_tokens=["current-token", "previous-token"],
    tenant_key="your-sisu-tenant-key",
    sandbox_url="https://sandbox.getoubliette.com",
    sandbox_timeout_seconds=4.5,
    pass_through_paths=("/health", "/ready", "/.well-known", "/auth/refresh", "/login"),
    lure_paths=("/api/v1/export/records", "/api/v1/internal/keys", "/api/v1/admin/ledger"),
    auth_401_on_expired=True,
)
app.add_middleware(OublietteDefangMiddleware, config=config)
```

- **`authorized_tokens` / `authorized_token` / `expected_token`**: One or more valid Bearer tokens (iterable or comma-separated string). Falls back to `AUTHORIZED_TOKENS`, `AUTHORIZED_TOKEN`, and `OUBLIETTE_BEARER_TOKEN`.
- **`tenant_key`**: Optional tenant key sent to the sandbox as `X-SiSu-Tenant-Key`. Falls back to `SISU_TENANT_KEY`, `OUBLIETTE_TENANT_KEY`, and `TENANT_KEY`.
- **`sandbox_url`**: Defaults to `https://sandbox.getoubliette.com` (overridden by `SANDBOX_URL` when left at the default).
- **`pass_through_paths`**: Segment-aware prefixes that bypass auth after untrusted `X-Oubliette-*` headers are stripped.
- **`lure_paths`**: Segment-aware trap prefixes that always silently shunt (`200 OK`) on missing or invalid credentials.
- **`auth_401_on_expired`** (default `True`): Returns `401 Unauthorized` with a `WWW-Authenticate: Bearer` challenge when an invalid or expired token hits a non-lure route. Set to `False` to silently shunt all auth failures.

## How to View Your Live GUI Dashboard

1. **Hosted Sandbox Dashboard**: Open your tenant-scoped live GUI in a browser at:
   ```text
   https://sandbox.getoubliette.com/dashboard?tenant=<YOUR_SISU_TENANT_KEY>
   ```
   Track your **Hits Left** in real time against your Oubliette Developer (Free) tier quota (**50,000 (`50k`) hits/month**). Make sure `tenant_key` (or `SISU_TENANT_KEY`) is configured so shunted requests forward `X-SiSu-Tenant-Key` and `X-SiSu-Plugin: python-sdk` to the sandbox.
2. **Raw Telemetry JSON Polling**: Query the `/telemetry` endpoint directly (with your `X-SiSu-Tenant-Key` header or `?tenant=<YOUR_SISU_TENANT_KEY>`) to inspect live metrics and JSON telemetry feeds:
   ```bash
   curl -s -H "X-SiSu-Tenant-Key: <YOUR_SISU_TENANT_KEY>" https://sandbox.getoubliette.com/telemetry
   ```
3. **Local Development Dashboard**: When running the local Oubliette sandbox or ASGI app locally on port `8000`, open:
   ```text
   http://localhost:8000/dashboard
   ```

## Compatibility

- Python `>=3.10`
- Any ASGI 3.0 application and server (`uvicorn`, `hypercorn`, `daphne`)

## Support & Contact

For any comments, suggestions or help, please email xanderthor@sisuworldwide.com
