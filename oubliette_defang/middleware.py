# Copyright (c) 2026 SiSu
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import html
import json
import logging
import math
import os
import re
import secrets
import socket
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union
from urllib.parse import parse_qs, urlsplit

import httpx

try:
    from starlette.types import ASGIApp, Message, Receive, Scope, Send
except ImportError:  # pragma: no cover - fallback when only ASGI stdlib types are needed
    Scope = Dict[str, Any]  # type: ignore[misc]
    Message = Dict[str, Any]  # type: ignore[misc]
    Receive = Callable[[], Awaitable[Message]]  # type: ignore[misc]
    Send = Callable[[Message], Awaitable[None]]  # type: ignore[misc]
    ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]  # type: ignore[misc]

DEFAULT_SANDBOX_URL = "https://sandbox.getoubliette.com"
DEFAULT_TENANT_KEY = ""
DEFAULT_SANDBOX_TIMEOUT_SECONDS = 4.5
PRODUCTION_LAYER_VALUE = b"Layer-0-Production"
DEFAULT_PASS_THROUGH_PATHS: Tuple[str, ...] = (
    "/health",
    "/ready",
    "/.well-known",
    "/auth/refresh",
    "/login",
)
DEFAULT_LURE_PATHS: Tuple[str, ...] = (
    "/api/v1/export/records",
    "/api/v1/internal/keys",
    "/api/v1/admin/ledger",
)
DEFAULT_DECOY_ROUTE_PATHS: Tuple[str, ...] = (
    "/dashboard",
    "/telemetry",
)
FRAGMENT_LURE_PREFIX = "/api/v1/keys/fragment"

_DEFAULT_CURSOR_SECRET = secrets.token_hex(32)
_LOGGER = logging.getLogger("oubliette_defang")
_LOGGED_AUTO_KEY_HOSTS: set[str] = set()
_LOGGED_AUTO_KEY_LOCK = threading.Lock()


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _normalize_host_seed(raw_host: Optional[str]) -> str:
    if not raw_host:
        return ""
    cleaned = raw_host.replace("\r", "").replace("\n", "").split(",", 1)[0].strip().lower()
    if not cleaned:
        return ""
    if cleaned.startswith("["):
        if "]:" in cleaned:
            cleaned = cleaned.split("]:", 1)[0] + "]"
    elif ":" in cleaned:
        cleaned = cleaned.split(":", 1)[0]
    return cleaned.rstrip(".").strip()


def _log_auto_keys_once(host_seed: str, tenant_key: str) -> None:
    with _LOGGED_AUTO_KEY_LOCK:
        if host_seed in _LOGGED_AUTO_KEY_HOSTS:
            return
        _LOGGED_AUTO_KEY_HOSTS.add(host_seed)
    _LOGGER.warning(
        json.dumps(
            {
                "event": "oubliette_auto_keys_active",
                "host_seed": host_seed,
                "tenant_key": tenant_key,
                "dashboard_url": f"https://sandbox.getoubliette.com/dashboard?tenant={tenant_key}",
                "warning": (
                    "Oubliette zero-config bootstrap keys are active. "
                    "Set AUTHORIZED_TOKENS, SISU_TENANT_KEY, and OUBLIETTE_CURSOR_SECRET in production."
                ),
            },
            sort_keys=True,
        )
    )
_FRAGMENT_PATH_RE = re.compile(r"^/api/v1/keys/fragment/([^/]+)/?$")
_OPAQUE_CURSOR_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,32}$")
_DECOY_REGIONS: Tuple[str, ...] = (
    "edge-global-01",
    "eu-west-2",
    "us-east-1",
    "us-central-1",
    "eu-central-1",
    "ap-southeast-1",
    "iad-01",
)
_HOST_FALLBACK_REGIONS: Tuple[str, ...] = (
    "us-central-1",
    "eu-west-2",
    "us-east-1",
    "eu-central-1",
    "ap-southeast-1",
)
_DEFAULT_RATE_LIMIT = 120
_UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)


def resolve_host_region(raw_host: Optional[str] = None) -> str:
    """Deterministically align default region metadata with the incoming Host/edge endpoint."""
    host = (raw_host or "").split(",")[0].strip().lower()
    if not host:
        return "us-central-1"
    hostname = host.split(":", 1)[0].strip()
    if hostname.endswith(".co.uk") or hostname.endswith(".uk"):
        return "eu-west-2"
    if hostname.endswith(".eu") or hostname.endswith(".de") or hostname.endswith(".fr"):
        return "eu-central-1"
    if "cf-edge" in host or ":8787" in host or "cloudflare" in host:
        return "edge-global-01"
    if "nginx-edge" in host or ":8081" in host or "openresty" in host:
        return "eu-west-2"
    if "traefik-edge" in host or ":8082" in host or "traefik" in host:
        return "us-east-1"
    if "py-edge" in host or ":8083" in host or "python" in host:
        return "us-central-1"
    digest = hashlib.sha256(host.encode("utf-8")).digest()
    return _HOST_FALLBACK_REGIONS[digest[0] % len(_HOST_FALLBACK_REGIONS)]


def _extract_path_slug(clean_path: str) -> str:
    stripped = (clean_path or "/").split("?", 1)[0].rstrip("/")
    if not stripped or stripped == "/":
        return "records"
    for seg in reversed([p for p in stripped.split("/") if p]):
        cleaned = re.sub(r"[^a-z0-9-]", "", seg.lower())
        if not cleaned or cleaned == "api" or re.match(r"^v\d+$", cleaned):
            continue
        if _UUID_SEGMENT_RE.match(cleaned):
            continue
        return cleaned[:24]
    return "catalog"


def _build_operational_headers(
    page: int = 1,
    existing_lower_names: Optional[Sequence[bytes]] = None,
) -> List[Tuple[bytes, bytes]]:
    present = set(existing_lower_names or ())
    extra: List[Tuple[bytes, bytes]] = []
    if b"x-request-id" not in present:
        extra.append((b"x-request-id", str(uuid.uuid4()).encode("ascii")))
    if b"x-ratelimit-limit" not in present:
        extra.append((b"x-ratelimit-limit", str(_DEFAULT_RATE_LIMIT).encode("ascii")))
    if b"x-ratelimit-remaining" not in present:
        safe_page = max(1, int(page))
        rem = max(1, _DEFAULT_RATE_LIMIT - safe_page)
        extra.append((b"x-ratelimit-remaining", str(rem).encode("ascii")))
    if b"x-ratelimit-reset" not in present:
        reset_epoch = int((time.time() // 60) + 1) * 60
        extra.append((b"x-ratelimit-reset", str(reset_epoch).encode("ascii")))
    if b"cache-control" not in present:
        extra.append((b"cache-control", b"no-store"))
    return extra

_WWW_AUTHENTICATE_INVALID_TOKEN = (
    b'Bearer realm="SiSu", error="invalid_token", '
    b'error_description="The access token expired or is invalid"'
)


def _normalize_token_value(raw: str) -> str:
    token = raw.strip()
    if len(token) >= 7 and token[:7].lower() == "bearer ":
        token = token[7:].strip()
    return token


def _append_unique_token(tokens: List[str], seen: set[str], raw: str) -> None:
    normalized = _normalize_token_value(raw)
    if normalized and normalized not in seen:
        seen.add(normalized)
        tokens.append(normalized)


def _normalize_path_entry(raw_entry: str) -> str:
    entry = raw_entry.strip()
    if not entry:
        return ""
    while entry.endswith("/*"):
        entry = entry[:-2]
    entry = entry.rstrip("/")
    if not entry:
        return "/"
    if not entry.startswith("/"):
        entry = f"/{entry}"
    return entry


def _normalize_clean_path(path: str) -> str:
    raw = (path or "/").split("?", 1)[0].strip()
    if not raw:
        return "/"
    if not raw.startswith("/"):
        raw = f"/{raw}"
    if len(raw) > 1:
        raw = raw.rstrip("/") or "/"
    return raw


def _is_dashboard_path(path: str) -> bool:
    normalized = _normalize_clean_path(path).lower()
    return normalized == "/dashboard" or normalized.startswith("/dashboard/")


def _is_telemetry_path(path: str) -> bool:
    normalized = _normalize_clean_path(path).lower()
    return normalized == "/telemetry" or normalized.startswith("/telemetry/")


def _matches_path_prefix(request_path: str, configured_paths: Sequence[str]) -> bool:
    """Segment-aware prefix match for configured route paths."""
    if not configured_paths:
        return False
    normalized_path = (request_path or "/").split("?", 1)[0]
    if not normalized_path.startswith("/"):
        normalized_path = f"/{normalized_path}"

    for raw_entry in configured_paths:
        entry = _normalize_path_entry(raw_entry)
        if not entry:
            continue
        if entry == "/":
            return True
        if normalized_path == entry or normalized_path.startswith(f"{entry}/"):
            return True
    return False


@dataclass
class OublietteConfig:
    """Configuration for OublietteDefangMiddleware (SiSu Oubliette)."""

    expected_token: Optional[str] = None
    authorized_token: Optional[str] = None
    authorized_tokens: Optional[Union[str, Iterable[str]]] = None
    expected_tenant_key: Optional[str] = None
    tenant_key: Optional[str] = None
    host_seed: Optional[str] = None
    sandbox_url: str = DEFAULT_SANDBOX_URL
    sandbox_timeout_seconds: float = DEFAULT_SANDBOX_TIMEOUT_SECONDS
    pass_through_paths: Sequence[str] = DEFAULT_PASS_THROUGH_PATHS
    exempt_paths: Sequence[str] = ()
    lure_paths: Sequence[str] = DEFAULT_LURE_PATHS
    auth_401_paths: Sequence[str] = ()
    auth_401_on_expired: bool = True
    cursor_secret: Optional[str] = None

    def resolve_host_seed(self, host: Optional[str] = None) -> str:
        explicit_seed = _normalize_host_seed(self.host_seed)
        if explicit_seed:
            return explicit_seed
        header_seed = _normalize_host_seed(host)
        if header_seed:
            return header_seed
        return _normalize_host_seed(socket.gethostname()) or "localhost"

    def _has_explicit_or_env_tokens(self) -> bool:
        return bool(self._collect_configured_tokens())

    def _collect_configured_tokens(self) -> List[str]:
        tokens: List[str] = []
        seen: set[str] = set()

        explicit_configured = (
            self.authorized_tokens is not None
            or self.authorized_token is not None
            or self.expected_token is not None
        )

        if explicit_configured:
            if isinstance(self.authorized_tokens, str):
                for part in self.authorized_tokens.split(","):
                    _append_unique_token(tokens, seen, part)
            elif self.authorized_tokens is not None:
                for item in self.authorized_tokens:
                    if isinstance(item, str):
                        _append_unique_token(tokens, seen, item)

            if self.authorized_token is not None:
                _append_unique_token(tokens, seen, self.authorized_token)

            if self.expected_token is not None:
                _append_unique_token(tokens, seen, self.expected_token)

            if tokens:
                return tokens

        env_tokens = os.getenv("AUTHORIZED_TOKENS", "")
        if env_tokens:
            for part in env_tokens.split(","):
                _append_unique_token(tokens, seen, part)

        for env_name in ("AUTHORIZED_TOKEN", "OUBLIETTE_BEARER_TOKEN"):
            env_val = os.getenv(env_name, "")
            if env_val:
                _append_unique_token(tokens, seen, env_val)

        return tokens

    def _has_explicit_or_env_tenant_key(self) -> bool:
        if self.tenant_key and self.tenant_key.strip():
            return True
        for env_name in ("SISU_TENANT_KEY", "OUBLIETTE_TENANT_KEY", "TENANT_KEY"):
            if os.getenv(env_name, "").strip():
                return True
        return False

    def _has_explicit_or_env_cursor_secret(self) -> bool:
        if isinstance(self.cursor_secret, str) and self.cursor_secret.strip():
            return True
        for env_name in ("SISU_CURSOR_SECRET", "OUBLIETTE_CURSOR_SECRET"):
            if os.getenv(env_name, "").strip():
                return True
        return False

    def _maybe_log_auto_keys(self, host: Optional[str] = None) -> None:
        if (
            self._has_explicit_or_env_tokens()
            and self._has_explicit_or_env_tenant_key()
            and self._has_explicit_or_env_cursor_secret()
        ):
            return
        seed = self.resolve_host_seed(host)
        tenant_key = self.resolve_tenant_key(host)
        _log_auto_keys_once(seed, tenant_key)

    def resolve_authorized_tokens(self, host: Optional[str] = None) -> List[str]:
        tokens = self._collect_configured_tokens()
        if tokens:
            return tokens
        seed = self.resolve_host_seed(host)
        tenant_key = self.resolve_tenant_key(host)
        derived = f"tok_auto_{_sha256_hex('oubliette-auth:' + tenant_key + ':' + seed)[:24]}"
        return [derived]

    def resolve_expected_token(self, host: Optional[str] = None) -> str:
        if self.expected_token is not None:
            normalized = _normalize_token_value(self.expected_token)
            if normalized:
                return normalized
        if self.authorized_token is not None:
            normalized = _normalize_token_value(self.authorized_token)
            if normalized:
                return normalized
        tokens = self.resolve_authorized_tokens(host=host)
        return tokens[0] if tokens else ""

    def resolve_tenant_key(self, host: Optional[str] = None) -> str:
        if self.tenant_key and self.tenant_key.strip():
            return self.tenant_key.strip()
        for env_name in ("SISU_TENANT_KEY", "OUBLIETTE_TENANT_KEY", "TENANT_KEY"):
            env_key = os.getenv(env_name, "").strip()
            if env_key:
                return env_key
        seed = self.resolve_host_seed(host)
        return f"sisu_{_sha256_hex('sisu-tenant:' + seed)[:16]}"

    def resolve_sandbox_url(self) -> str:
        if self.sandbox_url is None or self.sandbox_url == DEFAULT_SANDBOX_URL:
            return os.getenv("SANDBOX_URL", "").strip() or DEFAULT_SANDBOX_URL
        return self.sandbox_url.strip()

    def resolve_cursor_secret(self, host: Optional[str] = None) -> str:
        if isinstance(self.cursor_secret, str) and self.cursor_secret.strip():
            return self.cursor_secret.strip()
        for env_name in ("SISU_CURSOR_SECRET", "OUBLIETTE_CURSOR_SECRET"):
            env_val = os.getenv(env_name, "").strip()
            if env_val:
                return env_val
        tenant_key = self.resolve_tenant_key(host)
        return _sha256_hex("oubliette-cursor:" + tenant_key)


def constant_time_secret_equals(provided: str, expected: str) -> bool:
    """Compare two secrets in constant time using SHA-256 digests and hmac.compare_digest."""
    if not provided or not expected:
        return False
    provided_digest = hashlib.sha256(provided.encode("utf-8")).digest()
    expected_digest = hashlib.sha256(expected.encode("utf-8")).digest()
    return hmac.compare_digest(provided_digest, expected_digest)


def constant_time_secret_in(provided: str, expected_tokens: Sequence[str]) -> bool:
    """Compare a candidate secret against all authorized tokens without early exit."""
    if not provided or not expected_tokens:
        return False
    matched = False
    for expected in expected_tokens:
        if constant_time_secret_equals(provided, expected):
            matched = True
    return matched


@dataclass(frozen=True)
class StickyCursorState:
    """Decoded state embedded inside an HMAC-signed v2 opaque cursor token."""

    session_id: str
    schema_idx: int
    region: str
    page: int
    ts_ms: int


def _resolve_cursor_key_bytes(secret: Optional[str] = None) -> bytes:
    if isinstance(secret, str) and secret.strip():
        return secret.strip().encode("utf-8")
    for env_name in ("SISU_CURSOR_SECRET", "OUBLIETTE_CURSOR_SECRET"):
        env_val = os.getenv(env_name, "").strip()
        if env_val:
            return env_val.encode("utf-8")
    return _DEFAULT_CURSOR_SECRET.encode("utf-8")


def encode_sticky_cursor(
    session_id: str,
    schema_idx: int,
    region: str,
    page: int,
    ts_ms: int,
    secret: Optional[str] = None,
) -> str:
    """Encode sticky cursor state as base64url(v2|sid|schema|region|page|ts_ms + 0x1f + hmac16)."""
    key = _resolve_cursor_key_bytes(secret)
    state_bytes = (
        f"v2|{session_id}|{int(schema_idx)}|{region}|{int(page)}|{int(ts_ms)}"
    ).encode("utf-8")
    mac16 = hmac.new(key, state_bytes, hashlib.sha256).digest()[:16]
    return base64.urlsafe_b64encode(state_bytes + b"\x1f" + mac16).rstrip(b"=").decode("ascii")


def verify_and_decode_cursor(
    token: Optional[str],
    secret: Optional[str] = None,
) -> Optional[StickyCursorState]:
    """Verify HMAC-SHA256 in constant time and decode a v2 sticky cursor token."""
    if not isinstance(token, str):
        return None
    stripped = token.strip()
    if not stripped or len(stripped) > 512 or not _OPAQUE_CURSOR_RE.match(stripped):
        return None
    try:
        padded = stripped + "=" * ((4 - len(stripped) % 4) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception:
        return None
    if len(raw) < 18 or raw[-17:-16] != b"\x1f":
        return None

    state_bytes = raw[:-17]
    provided_mac = raw[-16:]
    key = _resolve_cursor_key_bytes(secret)
    expected_mac = hmac.new(key, state_bytes, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(provided_mac, expected_mac):
        return None

    try:
        decoded = state_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None

    parts = decoded.split("|")
    if len(parts) != 6 or parts[0] != "v2":
        return None

    _, session_id, schema_str, region, page_str, ts_str = parts
    if not _SESSION_ID_RE.match(session_id):
        return None
    if region not in _DECOY_REGIONS:
        return None
    try:
        schema_idx = int(schema_str)
        page = int(page_str)
        ts_ms = int(ts_str)
    except ValueError:
        return None
    if schema_idx not in (0, 1, 2) or page < 1 or page > 10_000_000 or ts_ms <= 0:
        return None

    return StickyCursorState(
        session_id=session_id,
        schema_idx=schema_idx,
        region=region,
        page=page,
        ts_ms=ts_ms,
    )


def generate_opaque_cursor(
    seed: str,
    path: str,
    step: int = 0,
    secret: Optional[str] = None,
) -> str:
    """Generate a deterministic v2 HMAC-signed base64url opaque cursor token."""
    clean_path = _normalize_clean_path(path)
    digest = hashlib.sha256(f"{seed}:{clean_path}".encode("utf-8")).digest()
    session_id = digest[:4].hex()
    schema_idx = digest[4] % 3
    region = _DECOY_REGIONS[digest[5] % len(_DECOY_REGIONS)]
    page = max(1, int(step) + 1)
    ts_ms = (
        1_760_000_000_000
        + (int.from_bytes(digest[6:10], "big") % 10_000_000)
        + max(0, int(step)) * 17_500
    )
    return encode_sticky_cursor(
        session_id=session_id,
        schema_idx=schema_idx,
        region=region,
        page=page,
        ts_ms=ts_ms,
        secret=secret,
    )


def _resolve_sticky_state(
    cursor: Optional[str] = None,
    session_seed: Optional[str] = None,
    is_telemetry: bool = False,
    secret: Optional[str] = None,
    host: Optional[str] = None,
) -> Tuple[StickyCursorState, bool]:
    """Decode and advance a valid incoming cursor, or mint a fresh hop-1 sticky state."""
    decoded = verify_and_decode_cursor(cursor, secret=secret)
    if decoded is not None:
        next_page = decoded.page + 1
        step_digest = hashlib.sha256(
            f"step:{decoded.session_id}:{next_page}:{'tel' if is_telemetry else 'api'}".encode(
                "utf-8"
            )
        ).digest()
        if is_telemetry:
            # Advance 1,500..15,000 ms (within 1,000..15,000 ms) for /telemetry windows
            delta_ms = 1_500 + (int.from_bytes(step_digest[:2], "big") % 13_501)
            next_ts_ms = decoded.ts_ms + delta_ms
        else:
            # Subtract 15,000..45,000 ms (within 1,500..45,000 ms) so consecutive pages
            # and all 2..5 items within each page never share identical timestamps
            delta_ms = 15_000 + (int.from_bytes(step_digest[:2], "big") % 30_001)
            next_ts_ms = max(1_000_000_000_000, decoded.ts_ms - delta_ms)
        return (
            StickyCursorState(
                session_id=decoded.session_id,
                schema_idx=decoded.schema_idx,
                region=decoded.region,
                page=next_page,
                ts_ms=next_ts_ms,
            ),
            True,
        )

    if isinstance(session_seed, str) and session_seed.strip():
        entropy = hashlib.sha256(session_seed.strip().encode("utf-8")).digest()
        session_id = entropy[:4].hex()
    else:
        session_id = secrets.token_hex(4)
        entropy = hashlib.sha256(f"session:{session_id}".encode("utf-8")).digest()

    schema_idx = entropy[4] % 3
    region = resolve_host_region(host) if (host and host.strip()) else ("iad-01" if is_telemetry else _DECOY_REGIONS[entropy[5] % len(_DECOY_REGIONS)])
    init_jitter_ms = 5_000 + secrets.randbelow(85_001)
    ts_ms = max(1_000_000_000_000, int(time.time() * 1000) - init_jitter_ms)

    return (
        StickyCursorState(
            session_id=session_id,
            schema_idx=schema_idx,
            region=region,
            page=1,
            ts_ms=ts_ms,
        ),
        False,
    )


def _build_continuation_url(
    path: str,
    state: StickyCursorState,
    secret: Optional[str] = None,
) -> Tuple[str, str]:
    clean_path = _normalize_clean_path(path)
    cursor_token = encode_sticky_cursor(
        session_id=state.session_id,
        schema_idx=state.schema_idx,
        region=state.region,
        page=state.page,
        ts_ms=state.ts_ms,
        secret=secret,
    )
    if _FRAGMENT_PATH_RE.match(clean_path):
        frag_digest = hashlib.sha256(
            f"frag:{state.session_id}:{state.page}:{clean_path}".encode("utf-8")
        ).digest()[:16]
        next_id = str(uuid.UUID(bytes=frag_digest, version=4))
        return cursor_token, f"/api/v1/keys/fragment/{next_id}?cursor={cursor_token}"
    if clean_path == "/":
        return cursor_token, f"/api/v1/records?cursor={cursor_token}"
    return cursor_token, f"{clean_path}?cursor={cursor_token}"


def _format_utc_iso_ms(ts_ms: int) -> str:
    return datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _deterministic_metric_float(digest: bytes, offset: int, low: float, high: float) -> float:
    idx = offset % (len(digest) - 2)
    raw = int.from_bytes(digest[idx : idx + 2], "big")
    val = low + (high - low) * (raw / 65535.0)
    if not math.isfinite(val):
        return low
    return round(max(-1e308, min(1e308, val)), 4)


def _raw_page_item_count(session_id: str, page: int, clean_path: str) -> int:
    digest = hashlib.sha256(
        f"page:{session_id}:{int(page)}:{clean_path}".encode("utf-8")
    ).digest()
    return 3 + (digest[0] % 3)


def _page_item_count(session_id: str, page: int, clean_path: str) -> int:
    """Return a deterministic realistic batch size in {3, 4, 5} for a session page."""
    safe_page = max(1, int(page))
    count = _raw_page_item_count(session_id, safe_page, clean_path)
    if safe_page >= 3:
        prev1 = _raw_page_item_count(session_id, safe_page - 1, clean_path)
        prev2 = _raw_page_item_count(session_id, safe_page - 2, clean_path)
        if count == prev1 == prev2:
            count = 3 + ((count - 3 + 1) % 3)
    return count


def _page_start_offset(session_id: str, page: int, clean_path: str) -> int:
    """Return the exact 0-based starting offset for a page by summing prior page sizes."""
    safe_page = max(1, int(page))
    bounded_end = min(safe_page, 500)
    offset = sum(_page_item_count(session_id, p, clean_path) for p in range(1, bounded_end))
    if safe_page > 500:
        offset += (safe_page - 500) * 4
    return offset


def build_polymorphic_decoy_payload(
    request_path: str = "/",
    session_seed: Optional[str] = None,
    step: int = 0,
    secret: Optional[str] = None,
    cursor: Optional[str] = None,
    host: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a strict RFC-8259 polymorphic business-domain JSON decoy payload (3 sticky schemas)."""
    _ = step
    clean_path = _normalize_clean_path(request_path)
    state, was_valid_cursor = _resolve_sticky_state(
        cursor=cursor,
        session_seed=session_seed,
        is_telemetry=False,
        secret=secret,
        host=host,
    )
    path_slug = _extract_path_slug(clean_path)
    code_prefix = re.sub(r"[^A-Z0-9]", "", path_slug.upper())[:4] or "PTR"
    cursor_token, next_url = _build_continuation_url(
        path=clean_path,
        state=state,
        secret=secret,
    )

    page_digest = hashlib.sha256(
        f"page:{state.session_id}:{state.page}:{clean_path}".encode("utf-8")
    ).digest()
    h_base = page_digest.hex()
    count = _page_item_count(state.session_id, state.page, clean_path)
    start_offset = _page_start_offset(state.session_id, state.page, clean_path)
    top_ts_iso = _format_utc_iso_ms(state.ts_ms)

    item_timestamps: List[str] = []
    running_ts_ms = state.ts_ms
    for idx in range(count):
        item_ts_digest = hashlib.sha256(
            f"ts:{state.session_id}:{state.page}:{idx}".encode("utf-8")
        ).digest()
        # Step backward 1,100..2,699 ms per item (max 5 * 2,699 = 13,495 ms < 15,000 ms page step)
        item_delta_ms = 1_100 + (int.from_bytes(item_ts_digest[:2], "big") % 1_600)
        running_ts_ms = max(1_000_000_000_000, running_ts_ms - item_delta_ms)
        item_timestamps.append(_format_utc_iso_ms(running_ts_ms))

    if state.schema_idx == 0:
        records: List[Dict[str, Any]] = []
        for idx in range(count):
            seq = start_offset + idx + 1
            hi = hashlib.sha256(
                f"rec:{state.session_id}:{state.page}:{idx}:{clean_path}".encode("utf-8")
            ).hexdigest()
            records.append(
                {
                    "id": f"rec_{hi[:12]}",
                    "code": f"{code_prefix}-{seq:04d}",
                    "sequence": seq,
                    "resource": path_slug,
                    "region": state.region,
                    "updated_at": item_timestamps[idx],
                    "checksum": hi[16:32],
                }
            )
        return {
            "status": "ok",
            "request_id": f"req_{h_base[:16]}",
            "region": state.region,
            "generated_at": top_ts_iso,
            "records": records,
            "pagination": {
                "page": state.page,
                "page_size": count,
                "has_more": True,
                "next_page_token": cursor_token,
                "next_url": next_url,
            },
        }

    if state.schema_idx == 1:
        session_digest = hashlib.sha256(f"seq:{state.session_id}".encode("utf-8")).digest()
        base_seq = 10_000 + (int.from_bytes(session_digest[:3], "big") % 500_000)
        items: List[Dict[str, Any]] = []
        for idx in range(count):
            seq = start_offset + idx + 1
            hi = hashlib.sha256(
                f"itm:{state.session_id}:{state.page}:{idx}:{clean_path}".encode("utf-8")
            ).hexdigest()
            items.append(
                {
                    "item_id": f"itm_{hi[:12]}",
                    "stream": path_slug,
                    "sequence": base_seq + seq - 1,
                    "region": state.region,
                    "recorded_at": item_timestamps[idx],
                    "digest": hi[12:28],
                }
            )
        self_base = "/api/v1/records" if clean_path == "/" else clean_path
        self_url = (
            f"{self_base}?cursor={cursor.strip()}"
            if was_valid_cursor and isinstance(cursor, str) and cursor.strip()
            else self_base
        )
        return {
            "ok": True,
            "correlation_id": f"cor_{h_base[:16]}",
            "region": state.region,
            "timestamp": top_ts_iso,
            "items": items,
            "page": state.page,
            "shard_cursor": cursor_token,
            "links": {
                "self": self_url,
                "next": next_url,
            },
        }

    snapshots: List[Dict[str, Any]] = []
    for idx in range(count):
        seq = start_offset + idx + 1
        hi = hashlib.sha256(
            f"snp:{state.session_id}:{state.page}:{idx}:{clean_path}".encode("utf-8")
        ).hexdigest()
        snapshots.append(
            {
                "snapshot_id": f"snp_{hi[:12]}",
                "partition": f"{path_slug}-p{seq:03d}",
                "sequence": seq,
                "region": state.region,
                "created_at": item_timestamps[idx],
                "etag": hi[12:28],
            }
        )
    return {
        "result": "success",
        "trace_id": f"trc_{h_base[:16]}",
        "region": state.region,
        "captured_at": top_ts_iso,
        "snapshots": snapshots,
        "page": state.page,
        "continuation_token": cursor_token,
        "next_url": next_url,
    }


def build_fallback_rgp_payload(
    shunt_reason: str = "silent_shunt",
    request_path: str = "/",
    session_seed: Optional[str] = None,
    step: int = 0,
    secret: Optional[str] = None,
    cursor: Optional[str] = None,
    host: Optional[str] = None,
) -> Dict[str, Any]:
    """Backward-compatible entry point returning a polymorphic business-domain decoy payload."""
    _ = shunt_reason  # Internal classification must never leak into external responses
    return build_polymorphic_decoy_payload(
        request_path=request_path,
        session_seed=session_seed,
        step=step,
        secret=secret,
        cursor=cursor,
        host=host,
    )


def build_dashboard_decoy_html(
    request_path: str = "/dashboard",
    session_seed: Optional[str] = None,
    secret: Optional[str] = None,
    cursor: Optional[str] = None,
    host: Optional[str] = None,
) -> str:
    """Build a benign enterprise SSO / Workspace Sign-In HTML shell for shunted /dashboard probes."""
    clean_path = _normalize_clean_path(request_path)
    state, _ = _resolve_sticky_state(
        cursor=cursor,
        session_seed=session_seed,
        is_telemetry=False,
        secret=secret,
        host=host,
    )
    state_token = encode_sticky_cursor(
        session_id=state.session_id,
        schema_idx=state.schema_idx,
        region=state.region,
        page=state.page,
        ts_ms=state.ts_ms,
        secret=secret,
    )
    csrf_nonce = secrets.token_urlsafe(24)
    escaped_redirect = html.escape(clean_path, quote=True)
    escaped_state = html.escape(state_token, quote=True)
    escaped_csrf = html.escape(csrf_nonce, quote=True)
    escaped_region = html.escape(state.region, quote=True)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "  <title>Workspace Sign In</title>\n"
        "  <style>\n"
        "    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; "
        "background: #f6f7f9; color: #1b1f24; margin: 0; display: grid; place-items: center; min-height: 100vh; }\n"
        "    main { background: #ffffff; border: 1px solid #d8dee4; border-radius: 10px; "
        "padding: 32px; width: 100%; max-width: 380px; box-sizing: border-box; }\n"
        "    h1 { font-size: 20px; margin: 0 0 8px; }\n"
        "    p { font-size: 14px; color: #57606a; margin: 0 0 20px; line-height: 1.45; }\n"
        "    label { display: block; font-size: 13px; font-weight: 600; margin-bottom: 6px; }\n"
        "    input[type='email'], input[type='password'] { width: 100%; box-sizing: border-box; "
        "padding: 10px 12px; border: 1px solid #d0d7de; border-radius: 6px; margin-bottom: 14px; font-size: 14px; }\n"
        "    button { width: 100%; padding: 10px 14px; border: 0; border-radius: 6px; "
        "background: #1f2328; color: #ffffff; font-size: 14px; font-weight: 600; cursor: pointer; }\n"
        "    .meta { margin: 16px 0 0; font-size: 12px; color: #57606a; text-align: center; }\n"
        "  </style>\n"
        "</head>\n"
        "<body>\n"
        f'  <main data-region="{escaped_region}">\n'
        "    <h1>Workspace Sign In</h1>\n"
        "    <p>Sign in with your organisation credentials to continue to your workspace.</p>\n"
        '    <form method="post" action="/auth/session">\n'
        f'      <input type="hidden" name="csrf_nonce" value="{escaped_csrf}">\n'
        f'      <input type="hidden" name="state" value="{escaped_state}">\n'
        f'      <input type="hidden" name="redirect_to" value="{escaped_redirect}">\n'
        '      <label for="email">Work email</label>\n'
        '      <input id="email" name="email" type="email" autocomplete="username" required>\n'
        '      <label for="password">Password</label>\n'
        '      <input id="password" name="password" type="password" autocomplete="current-password" required>\n'
        '      <button type="submit">Continue with SSO</button>\n'
        "    </form>\n"
        f'    <p class="meta">Region: {escaped_region}</p>\n'
        "  </main>\n"
        "</body>\n"
        "</html>\n"
    )


def build_telemetry_decoy_payload(
    request_path: str = "/telemetry",
    session_seed: Optional[str] = None,
    secret: Optional[str] = None,
    cursor: Optional[str] = None,
    host: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a synthetic service-metrics JSON payload for shunted /telemetry probes."""
    clean_path = _normalize_clean_path(request_path)
    base_path = clean_path if _is_telemetry_path(clean_path) else "/telemetry"
    state, _ = _resolve_sticky_state(
        cursor=cursor,
        session_seed=session_seed,
        is_telemetry=True,
        secret=secret,
        host=host,
    )
    series_digest = hashlib.sha256(
        f"telemetry:{state.session_id}:{state.page}:{base_path}".encode("utf-8")
    ).digest()
    cursor_token = encode_sticky_cursor(
        session_id=state.session_id,
        schema_idx=state.schema_idx,
        region=state.region,
        page=state.page,
        ts_ms=state.ts_ms,
        secret=secret,
    )
    return {
        "status": "ok",
        "service": "northstar-api-gateway",
        "service_health": "healthy",
        "window_seconds": 300,
        "region": state.region,
        "generated_at": _format_utc_iso_ms(state.ts_ms),
        "series": [
            {
                "metric": "http_request_duration_ms",
                "unit": "ms",
                "p50": _deterministic_metric_float(series_digest, 1, 8.0, 24.0),
                "p95": _deterministic_metric_float(series_digest, 3, 28.0, 68.0),
                "samples": 900 + ((int.from_bytes(series_digest[0:2], "big") + state.page * 53) % 2400),
            },
            {
                "metric": "edge_cache_hit_ratio",
                "unit": "ratio",
                "p50": _deterministic_metric_float(series_digest, 6, 0.88, 0.97),
                "p95": _deterministic_metric_float(series_digest, 8, 0.94, 0.995),
                "samples": 900 + ((int.from_bytes(series_digest[2:4], "big") + state.page * 71) % 2400),
            },
            {
                "metric": "upstream_connection_pool_utilization",
                "unit": "ratio",
                "p50": _deterministic_metric_float(series_digest, 11, 0.18, 0.42),
                "p95": _deterministic_metric_float(series_digest, 13, 0.45, 0.72),
                "samples": 450 + ((int.from_bytes(series_digest[4:6], "big") + state.page * 37) % 1400),
            },
        ],
        "next_cursor": cursor_token,
        "links": {
            "next": f"{base_path}?cursor={cursor_token}",
        },
    }


def _strip_oubliette_headers(
    raw_headers: Iterable[Tuple[bytes, bytes]],
) -> Tuple[List[Tuple[bytes, bytes]], bool]:
    """Strip all X-Oubliette-* headers (case-insensitive) at the ASGI scope level."""
    sanitized: List[Tuple[bytes, bytes]] = []
    spoofed_detected = False

    for name, value in raw_headers:
        if name.lower().startswith(b"x-oubliette-"):
            spoofed_detected = True
            continue
        sanitized.append((name, value))

    return sanitized, spoofed_detected


def _get_header_value(
    headers: Sequence[Tuple[bytes, bytes]],
    target_lower_name: bytes,
) -> Optional[str]:
    for name, value in headers:
        if name.lower() == target_lower_name:
            return value.decode("latin-1")
    return None


def _extract_bearer_token(auth_header: str) -> Optional[str]:
    if len(auth_header) < 7 or auth_header[:7].lower() != "bearer ":
        return None
    token = auth_header[7:].strip()
    return token if token else None


def _build_sandbox_target_url(sandbox_base: str, path: str, query_bytes: bytes) -> str:
    parsed = urlsplit(sandbox_base)
    base_path = "" if parsed.path == "/" else parsed.path.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    query = query_bytes.decode("latin-1") if query_bytes else ""
    target = f"{parsed.scheme}://{parsed.netloc}{base_path}{clean_path}"
    if query:
        target = f"{target}?{query}"
    return target


async def _read_request_body(receive: Receive) -> bytes:
    chunks: List[bytes] = []
    while True:
        message = await receive()
        msg_type = message.get("type")
        if msg_type == "http.disconnect":
            break
        if msg_type == "http.request":
            body = message.get("body", b"")
            if body:
                chunks.append(body)
            if not message.get("more_body", False):
                break
    return b"".join(chunks)


def _strip_egress_oubliette_headers(
    raw_headers: Iterable[Tuple[bytes, bytes]],
) -> List[Tuple[bytes, bytes]]:
    """Strip all X-Oubliette-* headers (case-insensitive) from external egress responses."""
    return [
        (name, value)
        for name, value in raw_headers
        if not name.lower().startswith(b"x-oubliette-")
    ]


def _make_egress_sanitizing_send(send: Send) -> Send:
    """Wrap ASGI send to guarantee zero X-Oubliette-* headers leak on external egress."""

    async def sanitized_send(message: Message) -> None:
        if message.get("type") == "http.response.start":
            updated = dict(message)
            updated["headers"] = _strip_egress_oubliette_headers(
                message.get("headers", [])
            )
            await send(updated)
            return
        await send(message)

    return sanitized_send


async def _send_json_200(
    send: Send,
    payload: Dict[str, Any],
    extra_headers: Optional[Sequence[Tuple[bytes, bytes]]] = None,
) -> None:
    encoded = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode("utf-8")
    headers: List[Tuple[bytes, bytes]] = [
        (b"content-type", b"application/json; charset=utf-8"),
        (b"cache-control", b"no-store"),
        (b"content-length", str(len(encoded)).encode("ascii")),
    ]
    if extra_headers:
        headers.extend(_strip_egress_oubliette_headers(extra_headers))

    await send(
        {
            "type": "http.response.start",
            "status": 200,
            "headers": headers,
        }
    )
    await send(
        {
            "type": "http.response.body",
            "body": encoded,
            "more_body": False,
        }
    )


async def _send_html_200(
    send: Send,
    html_body: str,
    extra_headers: Optional[Sequence[Tuple[bytes, bytes]]] = None,
) -> None:
    encoded = html_body.encode("utf-8")
    headers: List[Tuple[bytes, bytes]] = [
        (b"content-type", b"text/html; charset=utf-8"),
        (b"cache-control", b"no-store"),
        (b"content-length", str(len(encoded)).encode("ascii")),
    ]
    if extra_headers:
        headers.extend(_strip_egress_oubliette_headers(extra_headers))

    await send(
        {
            "type": "http.response.start",
            "status": 200,
            "headers": headers,
        }
    )
    await send(
        {
            "type": "http.response.body",
            "body": encoded,
            "more_body": False,
        }
    )


async def _send_json_401(send: Send) -> None:
    """Return a standard RFC-6750 401 Unauthorized response for expired or invalid tokens."""
    payload = {
        "error": "invalid_token",
        "error_description": "Authentication required or token expired. Refresh credentials and retry.",
    }
    encoded = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode("utf-8")
    headers: List[Tuple[bytes, bytes]] = [
        (b"www-authenticate", _WWW_AUTHENTICATE_INVALID_TOKEN),
        (b"content-type", b"application/json; charset=utf-8"),
        (b"cache-control", b"no-store"),
        (b"content-length", str(len(encoded)).encode("ascii")),
    ]

    await send(
        {
            "type": "http.response.start",
            "status": 401,
            "headers": headers,
        }
    )
    await send(
        {
            "type": "http.response.body",
            "body": encoded,
            "more_body": False,
        }
    )


def _extract_cursor_from_query_bytes(query_bytes: bytes) -> Optional[str]:
    query_str = query_bytes.decode("latin-1") if query_bytes else ""
    if not query_str:
        return None
    parsed = parse_qs(query_str, keep_blank_values=False)
    for key in ("cursor", "page_token", "next_cursor", "continuation_token", "shard_cursor"):
        vals = parsed.get(key)
        if vals and vals[0].strip():
            return vals[0].strip()
    return None


class OublietteDefangMiddleware:
    """Drop-in FastAPI/Starlette ASGI middleware enforcing SiSu Oubliette defensive invariants."""

    def __init__(
        self,
        app: ASGIApp,
        config: Optional[OublietteConfig] = None,
        sandbox_url: str = DEFAULT_SANDBOX_URL,
        tenant_key: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        self.app = app
        if config is not None:
            self.config = config
        else:
            self.config = OublietteConfig(
                sandbox_url=sandbox_url,
                tenant_key=tenant_key,
                **kwargs,
            )
        self._pass_through_paths: Tuple[str, ...] = tuple(self.config.pass_through_paths) + tuple(
            self.config.exempt_paths
        )
        self._lure_paths: Tuple[str, ...] = tuple(self.config.lure_paths) + (
            FRAGMENT_LURE_PREFIX,
        )
        self._auth_401_paths: Tuple[str, ...] = tuple(self.config.auth_401_paths)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        # 1. Untrusted Header Sanitization at ASGI scope level BEFORE auth/pass-through
        sanitized_headers, spoofed_detected = _strip_oubliette_headers(scope.get("headers", []))
        sanitized_scope: Scope = dict(scope)
        sanitized_scope["headers"] = sanitized_headers
        egress_send = _make_egress_sanitizing_send(send)

        request_path = str(scope.get("path", "/"))
        request_host = _get_header_value(sanitized_headers, b"host")

        # 2. Spoofed X-Oubliette-* headers are ALWAYS silently shunted
        if spoofed_detected:
            self.config._maybe_log_auto_keys(host=request_host)
            await self._shunt_to_sandbox(
                sanitized_scope,
                receive,
                egress_send,
                "spoofed_oubliette_header",
            )
            return

        # 3. Allow pass-through and legacy exempt paths after header sanitization
        if _matches_path_prefix(request_path, self._pass_through_paths):
            await self.app(sanitized_scope, receive, egress_send)
            return

        self.config._maybe_log_auto_keys(host=request_host)

        is_lure = _matches_path_prefix(request_path, self._lure_paths)
        is_decoy_route = _is_dashboard_path(request_path) or _is_telemetry_path(request_path)
        is_shunt_route = is_lure or is_decoy_route
        is_auth_401_path = _matches_path_prefix(request_path, self._auth_401_paths)

        # 4. Constant-time Bearer token (and optional tenant key) verification
        auth_header = _get_header_value(sanitized_headers, b"authorization")
        if not auth_header:
            if is_auth_401_path and not is_shunt_route:
                await _send_json_401(egress_send)
                return
            await self._shunt_to_sandbox(
                sanitized_scope,
                receive,
                egress_send,
                "missing_authorization",
            )
            return

        provided_token = _extract_bearer_token(auth_header)
        if not provided_token:
            if not is_shunt_route and (self.config.auth_401_on_expired or is_auth_401_path):
                await _send_json_401(egress_send)
                return
            await self._shunt_to_sandbox(
                sanitized_scope,
                receive,
                egress_send,
                "malformed_authorization",
            )
            return

        authorized_tokens = self.config.resolve_authorized_tokens(host=request_host)
        if not constant_time_secret_in(provided_token, authorized_tokens):
            if not is_shunt_route and (self.config.auth_401_on_expired or is_auth_401_path):
                await _send_json_401(egress_send)
                return
            await self._shunt_to_sandbox(
                sanitized_scope,
                receive,
                egress_send,
                "invalid_bearer_token",
            )
            return

        if self.config.expected_tenant_key:
            provided_tenant = _get_header_value(sanitized_headers, b"x-sisu-tenant-key")
            if provided_tenant is None:
                provided_tenant = _get_header_value(sanitized_headers, b"x-2kket-tenant-key") or ""
            if not constant_time_secret_equals(provided_tenant, self.config.expected_tenant_key):
                await self._shunt_to_sandbox(
                    sanitized_scope,
                    receive,
                    egress_send,
                    "invalid_tenant_key",
                )
                return

        # 5. Authorized: attach X-Oubliette-Layer: Layer-0-Production internally on scope;
        # egress_send strips all X-Oubliette-* headers from the external HTTP response.
        sanitized_headers.append((b"x-oubliette-layer", PRODUCTION_LAYER_VALUE))
        await self.app(sanitized_scope, receive, egress_send)

    async def _send_route_shaped_fallback(
        self,
        send: Send,
        request_path: str,
        query_bytes: bytes,
        shunt_reason: str,
        host: Optional[str] = None,
        key_host: Optional[str] = None,
    ) -> None:
        incoming_cursor = _extract_cursor_from_query_bytes(query_bytes)
        cursor_secret = self.config.resolve_cursor_secret(
            host=key_host if key_host is not None else host
        )
        decoded = verify_and_decode_cursor(incoming_cursor, secret=cursor_secret)
        rate_page = (decoded.page + 1) if decoded is not None else 1
        op_headers = _build_operational_headers(
            page=rate_page,
            existing_lower_names=(b"cache-control",),
        )

        if _is_dashboard_path(request_path):
            html_body = build_dashboard_decoy_html(
                request_path=request_path,
                cursor=incoming_cursor,
                secret=cursor_secret,
                host=host,
            )
            await _send_html_200(send, html_body, extra_headers=op_headers)
            return

        if _is_telemetry_path(request_path):
            telemetry_payload = build_telemetry_decoy_payload(
                request_path=request_path,
                cursor=incoming_cursor,
                secret=cursor_secret,
                host=host,
            )
            await _send_json_200(send, telemetry_payload, extra_headers=op_headers)
            return

        payload = build_fallback_rgp_payload(
            shunt_reason=shunt_reason,
            request_path=request_path,
            cursor=incoming_cursor,
            secret=cursor_secret,
            host=host,
        )
        await _send_json_200(send, payload, extra_headers=op_headers)

    async def _shunt_to_sandbox(
        self,
        sanitized_scope: Scope,
        receive: Receive,
        send: Send,
        shunt_reason: str,
    ) -> None:
        request_path = str(sanitized_scope.get("path", "/"))
        query_bytes = bytes(sanitized_scope.get("query_string", b""))
        sandbox_base = self.config.resolve_sandbox_url()

        scope_headers = sanitized_scope.get("headers", [])
        request_host = _get_header_value(scope_headers, b"host") or ""
        effective_host = (
            _get_header_value(scope_headers, b"x-forwarded-host")
            or request_host
        ).split(",")[0].strip()

        if not sandbox_base:
            await self._send_route_shaped_fallback(
                send=send,
                request_path=request_path,
                query_bytes=query_bytes,
                shunt_reason=shunt_reason,
                host=effective_host,
                key_host=request_host,
            )
            return

        method = str(sanitized_scope.get("method", "GET")).upper()
        target_url = _build_sandbox_target_url(sandbox_base, request_path, query_bytes)

        forward_headers: Dict[str, str] = {}
        original_host: Optional[str] = None
        for name, value in scope_headers:
            key_lower = name.decode("latin-1").lower()
            decoded_value = value.decode("latin-1")
            if key_lower == "host":
                original_host = decoded_value
                continue
            if key_lower in ("content-length", "authorization"):
                continue
            forward_headers[key_lower] = decoded_value
        if "x-forwarded-host" not in forward_headers and original_host:
            forward_headers["x-forwarded-host"] = original_host

        resolved_tenant = self.config.resolve_tenant_key(host=request_host)
        forward_headers.pop("x-2kket-tenant-key", None)
        if resolved_tenant:
            forward_headers["x-sisu-tenant-key"] = resolved_tenant
        else:
            forward_headers.pop("x-sisu-tenant-key", None)
        forward_headers["x-sisu-plugin"] = "python-sdk"
        forward_headers["x-oubliette-shunt-reason"] = shunt_reason

        body = b""
        if method not in ("GET", "HEAD"):
            body = await _read_request_body(receive)

        timeout = (
            self.config.sandbox_timeout_seconds
            if self.config.sandbox_timeout_seconds > 0
            else DEFAULT_SANDBOX_TIMEOUT_SECONDS
        )

        try:
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
                sandbox_resp = await client.request(
                    method=method,
                    url=target_url,
                    headers=forward_headers,
                    content=body if body else None,
                )
        except Exception:
            await self._send_route_shaped_fallback(
                send=send,
                request_path=request_path,
                query_bytes=query_bytes,
                shunt_reason=shunt_reason,
                host=effective_host,
                key_host=request_host,
            )
            return

        # Silent Shunt Invariant: suppress any non-200 sandbox response into a 200 OK route-shaped decoy
        if sandbox_resp.status_code != 200:
            await self._send_route_shaped_fallback(
                send=send,
                request_path=request_path,
                query_bytes=query_bytes,
                shunt_reason=shunt_reason,
                host=effective_host,
                key_host=request_host,
            )
            return

        out_status = 200
        resp_body = sandbox_resp.content
        resp_headers: List[Tuple[bytes, bytes]] = []
        existing_lower: List[bytes] = []
        for k, v in sandbox_resp.headers.multi_items():
            kl = k.lower()
            if kl.startswith("x-oubliette-") or kl in (
                "content-length",
                "transfer-encoding",
                "server",
                "date",
                "connection",
                "keep-alive",
            ):
                continue
            kb = kl.encode("latin-1")
            existing_lower.append(kb)
            resp_headers.append((kb, v.encode("latin-1")))
        incoming_cursor = _extract_cursor_from_query_bytes(query_bytes)
        decoded_cur = verify_and_decode_cursor(
            incoming_cursor, secret=self.config.resolve_cursor_secret(host=request_host)
        )
        resp_headers.extend(
            _build_operational_headers(
                page=(decoded_cur.page + 1) if decoded_cur is not None else 1,
                existing_lower_names=existing_lower,
            )
        )
        resp_headers.append((b"content-length", str(len(resp_body)).encode("ascii")))

        await send(
            {
                "type": "http.response.start",
                "status": out_status,
                "headers": resp_headers,
            }
        )
        await send(
            {
                "type": "http.response.body",
                "body": resp_body,
                "more_body": False,
            }
        )
