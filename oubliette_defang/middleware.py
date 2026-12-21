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

import asyncio
import base64
from datetime import datetime, timezone
from email.utils import formatdate
import hashlib
import hmac
import html
import ipaddress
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

from .canary import generate_canary_id

try:
    from starlette.types import ASGIApp, Message, Receive, Scope, Send
except ImportError:  # pragma: no cover - fallback when only ASGI stdlib types are needed
    Scope = Dict[str, Any]  # type: ignore[misc]
    Message = Dict[str, Any]  # type: ignore[misc]
    Receive = Callable[[], Awaitable[Message]]  # type: ignore[misc]
    Send = Callable[[Message], Awaitable[None]]  # type: ignore[misc]
    ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]  # type: ignore[misc]

SDK_VERSION = "1.7.0"
DEFAULT_SANDBOX_URL = "https://sandbox.getoubliette.com"
DEFAULT_TENANT_KEY = ""
DEFAULT_SANDBOX_TIMEOUT_SECONDS = 4.5
DEFAULT_MODE = "shadow-log-only"
VALID_MODES: Tuple[str, ...] = ("shadow-log-only", "api-closed", "web-selective")
DEFAULT_SCHEMA_PROFILE = "generic-api"
VALID_SCHEMA_PROFILES: Tuple[str, ...] = (
    "generic-api",
    "catalog",
    "ledger",
    "metrics-series",
)
DEFAULT_DECOY_API_VERSION = "2026-04-01"
DEFAULT_TELEMETRY_DECOY_STYLE = "status-summary"
VALID_TELEMETRY_DECOY_STYLES: Tuple[str, ...] = (
    "status-summary",
    "auth-shell",
    "metrics-stub",
)
DEFAULT_DECOY_LATENCY_JITTER_MS = 0
DEFAULT_DRIFT_STRENGTH = 0.25
DEFAULT_PROTECTED_PATH_PREFIXES: Tuple[str, ...] = ("/api/",)
DEFAULT_DECOY_EXECUTION = "edge-local"
VALID_DECOY_EXECUTIONS: Tuple[str, ...] = ("edge-local", "remote")
DEFAULT_EDGE_MAX_SHUNT_RPS = 100.0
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
_PROCESS_TELEMETRY_SALT = secrets.token_hex(32)
_LOGGER = logging.getLogger("oubliette_defang")
_DEDUP_WARNINGS: set[str] = set()
_DEDUP_WARNINGS_LOCK = threading.Lock()
_BACKGROUND_TASKS: set[asyncio.Task[Any]] = set()

_SENSITIVE_TELEMETRY_HEADERS = frozenset(
    {
        "cookie",
        "set-cookie",
        "authorization",
        "proxy-authorization",
        "cf-access-jwt-assertion",
    }
)


def reset_deduplicated_warnings() -> None:
    """Clear deduplicated warning state (intended for test isolation)."""
    with _DEDUP_WARNINGS_LOCK:
        _DEDUP_WARNINGS.clear()


def _warn_once(key: str, event: str, **details: Any) -> bool:
    """Emit a structured warning at most once per process for a given key."""
    with _DEDUP_WARNINGS_LOCK:
        if key in _DEDUP_WARNINGS:
            return False
        _DEDUP_WARNINGS.add(key)
    payload = {"event": event, **details}
    _LOGGER.warning(json.dumps(payload, sort_keys=True))
    return True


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


_BASE62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_ENTITY_NAMES: Tuple[str, ...] = (
    "Harborline Logistics",
    "Meridian Freight Systems",
    "Kestrel Cloud Services",
    "Alderwood Treasury",
    "Brampton Data Group",
    "Solstice Energy Partners",
    "Cairn Infrastructure",
    "Northbridge Clearing",
    "Vespera Telecom",
    "Halcyon BioLabs",
)
_RECORD_STATUSES: Tuple[str, ...] = (
    "settled",
    "active",
    "reconciled",
    "verified",
    "pending_review",
)
_RECORD_CATEGORIES: Tuple[str, ...] = (
    "settlement",
    "disbursement",
    "clearing",
    "invoice_sync",
    "usage_metering",
)


def _base62_from_bytes(data: bytes, length: int = 10) -> str:
    val = int.from_bytes(data, "big")
    chars: List[str] = []
    for _ in range(length):
        val, rem = divmod(val, 62)
        chars.append(_BASE62_ALPHABET[rem])
    return "".join(reversed(chars))


def _non_round_amount(digest: bytes, offset: int, low: float = 19.0, high: float = 4850.0) -> float:
    idx = offset % max(1, len(digest) - 4)
    unit = int.from_bytes(digest[idx : idx + 4], "big") / 4294967295.0
    cents = int(round((low + (high - low) * unit) * 100))
    if cents % 100 == 0:
        cents += 37
    elif cents % 10 == 0:
        cents += 3
    return round(cents / 100.0, 2)


def _derive_brand_from_host(host: Optional[str]) -> str:
    norm = _normalize_host_seed(host)
    if not norm or norm in ("localhost", "testserver", "127.0.0.1", "0.0.0.0", "[::1]", "::1"):
        return "API Workspace"
    try:
        ipaddress.ip_address(norm.strip("[]"))
        return "API Workspace"
    except ValueError:
        pass
    labels = [part for part in norm.split(".") if part]
    strip_prefixes = {
        "api",
        "edge",
        "gw",
        "gateway",
        "www",
        "py-edge",
        "cf-edge",
        "nginx-edge",
        "traefik-edge",
        "app",
        "portal",
    }
    while len(labels) > 1 and labels[0] in strip_prefixes:
        labels.pop(0)
    if not labels:
        return "API Workspace"
    primary = re.sub(r"[^a-zA-Z0-9]+", " ", labels[0]).strip()
    if not primary or primary.lower() in ("example", "localhost", "testserver"):
        return "API Workspace"
    titled = " ".join(word.capitalize() for word in primary.split())
    return f"{titled} Workspace" if len(titled.split()) == 1 else titled


def _derive_service_slug(brand_name: Optional[str] = None, host: Optional[str] = None) -> str:
    raw = (brand_name or "").strip() or _derive_brand_from_host(host)
    cleaned = re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")
    if not cleaned or cleaned in ("api-workspace", "workspace"):
        return "api-gateway"
    if cleaned.endswith("-workspace"):
        cleaned = cleaned[: -len("-workspace")].strip("-") or "api"
    return f"{cleaned[:24]}-api"


def _daily_bucket(now_epoch: Optional[int] = None) -> str:
    ts = float(now_epoch) if now_epoch is not None else time.time()
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def _daily_bucket_base_epoch(daily_bucket: str) -> int:
    dt = datetime.strptime(daily_bucket, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    return int(dt.timestamp()) + 72_000  # 20:00:00Z anchor within bucket


def _build_operational_headers(
    page: int = 1,
    existing_lower_names: Optional[Sequence[bytes]] = None,
    *,
    body_bytes: Optional[bytes] = None,
    session_id: str = "",
    ts_ms: Optional[int] = None,
    cache_control: str = "private, max-age=15",
    api_version: str = DEFAULT_DECOY_API_VERSION,
    include_security_headers: bool = False,
) -> List[Tuple[bytes, bytes]]:
    present = set(existing_lower_names or ())
    extra: List[Tuple[bytes, bytes]] = []
    if b"x-request-id" not in present:
        if body_bytes is not None and session_id:
            req_digest = hashlib.sha256(f"req:{session_id}:{page}".encode("utf-8")).digest()
            req_id = f"req_{_base62_from_bytes(req_digest[:12], 12)}"
        else:
            req_id = f"req_{_base62_from_bytes(uuid.uuid4().bytes[:12], 12)}"
        extra.append((b"x-request-id", req_id.encode("ascii")))
    if b"etag" not in present and body_bytes is not None:
        etag_val = f'"{hashlib.sha256(body_bytes).hexdigest()[:16]}"'
        extra.append((b"etag", etag_val.encode("ascii")))
    if b"last-modified" not in present:
        epoch_sec = (ts_ms / 1000.0) if ts_ms is not None else time.time()
        extra.append((b"last-modified", formatdate(epoch_sec, usegmt=True).encode("ascii")))
    if b"vary" not in present:
        extra.append((b"vary", b"Accept-Encoding, Authorization"))
    if b"ratelimit-limit" not in present:
        extra.append((b"ratelimit-limit", str(_DEFAULT_RATE_LIMIT).encode("ascii")))
    if b"ratelimit-remaining" not in present:
        safe_page = max(1, int(page))
        sess_hash = hashlib.sha256(f"rl:{session_id}:{safe_page}".encode("utf-8")).digest()[0] if session_id else 0
        rem = max(1, _DEFAULT_RATE_LIMIT - ((sess_hash % 17) + safe_page))
        extra.append((b"ratelimit-remaining", str(rem).encode("ascii")))
    if b"ratelimit-reset" not in present:
        epoch_base = int(ts_ms // 1000) if ts_ms is not None else int(time.time())
        reset_epoch = ((epoch_base // 60) + 1) * 60
        extra.append((b"ratelimit-reset", str(reset_epoch).encode("ascii")))
    if b"x-content-type-options" not in present:
        extra.append((b"x-content-type-options", b"nosniff"))
    if b"x-api-version" not in present and api_version:
        extra.append((b"x-api-version", api_version.encode("ascii")))
    if b"cache-control" not in present:
        extra.append((b"cache-control", cache_control.encode("ascii")))
    if include_security_headers:
        if b"x-frame-options" not in present:
            extra.append((b"x-frame-options", b"DENY"))
        if b"content-security-policy" not in present:
            extra.append(
                (
                    b"content-security-policy",
                    b"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'",
                )
            )
        if b"referrer-policy" not in present:
            extra.append((b"referrer-policy", b"no-referrer"))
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


def _parse_cidr_networks(raw_cidrs: Union[str, Sequence[str], None]) -> Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], ...]:
    items: List[str] = []
    if isinstance(raw_cidrs, str):
        items = [part.strip() for part in raw_cidrs.split(",") if part.strip()]
    elif raw_cidrs:
        items = [str(part).strip() for part in raw_cidrs if str(part).strip()]
    networks: List[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]] = []
    for item in items:
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return tuple(networks)


def _extract_client_ip(scope: Scope, headers: Sequence[Tuple[bytes, bytes]]) -> str:
    cf_ip = _get_header_value(headers, b"cf-connecting-ip")
    if cf_ip and cf_ip.strip():
        return cf_ip.split(",", 1)[0].strip()
    xff = _get_header_value(headers, b"x-forwarded-for")
    if xff and xff.strip():
        return xff.split(",", 1)[0].strip()
    client = scope.get("client")
    if isinstance(client, (tuple, list)) and client:
        return str(client[0]).strip()
    return ""


def _ip_in_networks(
    client_ip: str,
    networks: Sequence[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]],
) -> bool:
    if not client_ip or not networks:
        return False
    try:
        addr = ipaddress.ip_address(client_ip.strip())
    except ValueError:
        return False
    return any(addr in net for net in networks)


def hash_client_ip(client_ip: str, now: Optional[datetime] = None) -> str:
    """Hash client IP with a daily-rotated salt so raw IPs never leave the edge."""
    cleaned = (client_ip or "").strip()
    if not cleaned:
        return "anonymous"
    current = now or datetime.now(timezone.utc)
    day_str = current.strftime("%Y-%m-%d")
    daily_salt = hmac.new(
        _PROCESS_TELEMETRY_SALT.encode("utf-8"),
        day_str.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hashlib.sha256(f"{daily_salt}:{day_str}:{cleaned}".encode("utf-8")).hexdigest()[:16]


def scrub_telemetry_event(
    *,
    method: str,
    path: str,
    query_bytes: bytes,
    headers: Sequence[Tuple[bytes, bytes]],
    client_ip: str,
    host: str,
    mode: str,
    action: str,
    reason: str,
    decoy_execution: str,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Build a PII-scrubbed telemetry event: strips auth/cookies/body/query values and hashes IP."""
    query_str = query_bytes.decode("latin-1") if query_bytes else ""
    query_keys = sorted(set(parse_qs(query_str, keep_blank_values=True).keys())) if query_str else []

    safe_headers: Dict[str, str] = {}
    for name, value in headers:
        kl = name.decode("latin-1").lower()
        if (
            kl in _SENSITIVE_TELEMETRY_HEADERS
            or kl.startswith("cf-access-client-")
            or kl.startswith("x-oubliette-")
        ):
            continue
        if kl in ("user-agent", "accept", "content-type", "x-forwarded-host", "host"):
            safe_headers[kl] = value.decode("latin-1")[:256]

    current = now or datetime.now(timezone.utc)
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": current.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode,
        "action": action,
        "reason": reason,
        "method": method.upper(),
        "path": _normalize_clean_path(path),
        "query_keys": query_keys,
        "host": _normalize_host_seed(host),
        "client_ip_hash": hash_client_ip(client_ip, now=current),
        "user_agent": safe_headers.get("user-agent", ""),
        "headers": safe_headers,
        "decoy_execution": decoy_execution,
        "plugin_platform": "python-sdk",
        "sdk_version": SDK_VERSION,
    }


def _verify_cf_access_jwt_structure(
    token: str,
    required_aud: Optional[str] = None,
) -> Tuple[bool, str]:
    """Validate Cf-Access-Jwt-Assertion 3-part JWT structure, JSON claims, exp, and optional aud."""
    cleaned = (token or "").strip()
    parts = cleaned.split(".")
    if len(parts) != 3 or any(not p for p in parts):
        return False, "malformed_cf_access_jwt"
    try:
        header_padded = parts[0] + "=" * ((4 - len(parts[0]) % 4) % 4)
        payload_padded = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
        header = json.loads(base64.urlsafe_b64decode(header_padded.encode("ascii")).decode("utf-8"))
        payload = json.loads(base64.urlsafe_b64decode(payload_padded.encode("ascii")).decode("utf-8"))
    except Exception:
        return False, "malformed_cf_access_jwt"
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return False, "malformed_cf_access_jwt"

    exp = payload.get("exp")
    if exp is not None:
        if not isinstance(exp, (int, float)) or isinstance(exp, bool):
            return False, "malformed_cf_access_jwt"
        if float(exp) <= time.time():
            return False, "expired_cf_access_jwt"

    if required_aud:
        aud = payload.get("aud")
        if isinstance(aud, str):
            if not constant_time_secret_equals(aud, required_aud):
                return False, "invalid_cf_access_aud"
        elif isinstance(aud, list):
            if not constant_time_secret_in(required_aud, [str(a) for a in aud]):
                return False, "invalid_cf_access_aud"
        else:
            return False, "invalid_cf_access_aud"

    return True, "valid"


def _is_html_navigation(headers: Sequence[Tuple[bytes, bytes]]) -> bool:
    accept = (_get_header_value(headers, b"accept") or "").lower()
    sec_fetch_mode = (_get_header_value(headers, b"sec-fetch-mode") or "").lower()
    sec_fetch_dest = (_get_header_value(headers, b"sec-fetch-dest") or "").lower()
    return (
        "text/html" in accept
        or sec_fetch_mode == "navigate"
        or sec_fetch_dest == "document"
    )


class _ShuntTokenBucket:
    """Bounded thread-safe token-bucket rate limiter for shunted edge traffic."""

    def __init__(self, rps: float) -> None:
        self._rate = max(0.0, float(rps))
        self._capacity = max(1.0, self._rate) if self._rate > 0 else 0.0
        self._tokens = self._capacity
        self._last = time.monotonic()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        if self._rate <= 0.0:
            return False
        now = time.monotonic()
        with self._lock:
            elapsed = max(0.0, now - self._last)
            self._last = now
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return True
            return False


def normalize_schema_profile(raw_profile: Optional[str]) -> str:
    """Normalize schema profile into one of generic-api, catalog, ledger, metrics-series."""
    cleaned = (raw_profile or "").strip().lower()
    if cleaned in VALID_SCHEMA_PROFILES:
        return cleaned
    return DEFAULT_SCHEMA_PROFILE


@dataclass
class OublietteConfig:
    """Configuration for OublietteDefangMiddleware (SiSu Oubliette v1.7.0)."""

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
    oubliette_mode: Optional[str] = None
    protected_path_prefixes: Sequence[str] = DEFAULT_PROTECTED_PATH_PREFIXES
    shunt_html_navigation: bool = False
    verified_crawler_cidrs: Union[str, Sequence[str]] = ()
    decoy_execution: Optional[str] = None
    edge_max_shunt_rps: Optional[float] = None
    origin_url: Optional[str] = None
    cf_access_client_id: Optional[str] = None
    cf_access_client_secret: Optional[str] = None
    cf_access_required_aud: Optional[str] = None
    ingest_secret: Optional[str] = None
    schema_profile: Optional[str] = None
    canary_enabled: bool = True
    canary_secret: Optional[str] = None
    drift_strength: Optional[float] = None
    decoy_brand_name: Optional[str] = None
    telemetry_decoy_style: Optional[str] = None
    decoy_api_version: Optional[str] = None
    decoy_latency_jitter_ms: Optional[int] = None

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

    def resolve_authorized_tokens(self, host: Optional[str] = None) -> List[str]:
        """Return configured Bearer tokens; never generate predictable tok_auto_* defaults."""
        _ = host
        return self._collect_configured_tokens()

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

    def resolve_mode(self) -> str:
        """Resolve effective Oubliette mode, failing safe to shadow-log-only if api-closed lacks tokens."""
        raw_mode = (
            self.oubliette_mode
            if isinstance(self.oubliette_mode, str) and self.oubliette_mode.strip()
            else os.getenv("OUBLIETTE_MODE", "")
        )
        candidate = raw_mode.strip().lower() if raw_mode else DEFAULT_MODE
        if candidate not in VALID_MODES:
            candidate = DEFAULT_MODE
        if candidate == "api-closed" and not self._collect_configured_tokens():
            _warn_once(
                "oubliette_unconfigured_auth_tokens",
                "oubliette_unconfigured_auth_tokens",
                configured_mode="api-closed",
                effective_mode="shadow-log-only",
                message="AUTHORIZED_TOKENS is empty/unset while OUBLIETTE_MODE=api-closed; failing safe to shadow-log-only.",
            )
            return "shadow-log-only"
        return candidate

    def resolve_decoy_execution(self) -> str:
        raw = (
            self.decoy_execution
            if isinstance(self.decoy_execution, str) and self.decoy_execution.strip()
            else (os.getenv("OUBLIETTE_DECOY_EXECUTION", "") or os.getenv("DECOY_EXECUTION", ""))
        )
        candidate = raw.strip().lower() if raw else DEFAULT_DECOY_EXECUTION
        if candidate not in VALID_DECOY_EXECUTIONS:
            return DEFAULT_DECOY_EXECUTION
        return candidate

    def resolve_edge_max_shunt_rps(self) -> float:
        if self.edge_max_shunt_rps is not None:
            return float(self.edge_max_shunt_rps)
        raw_env = os.getenv("EDGE_MAX_SHUNT_RPS", "").strip()
        if raw_env:
            try:
                return float(raw_env)
            except ValueError:
                pass
        return DEFAULT_EDGE_MAX_SHUNT_RPS

    def resolve_protected_path_prefixes(self) -> Tuple[str, ...]:
        env_raw = os.getenv("OUBLIETTE_PROTECTED_PATH_PREFIXES", "").strip()
        if self.protected_path_prefixes != DEFAULT_PROTECTED_PATH_PREFIXES or not env_raw:
            return tuple(self.protected_path_prefixes)
        return tuple(p.strip() for p in env_raw.split(",") if p.strip()) or DEFAULT_PROTECTED_PATH_PREFIXES

    def resolve_verified_crawler_networks(
        self,
    ) -> Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], ...]:
        if self.verified_crawler_cidrs:
            return _parse_cidr_networks(self.verified_crawler_cidrs)
        return _parse_cidr_networks(os.getenv("VERIFIED_CRAWLER_CIDRS", ""))

    def resolve_origin_url(self) -> str:
        if isinstance(self.origin_url, str) and self.origin_url.strip():
            return self.origin_url.strip()
        return os.getenv("ORIGIN_URL", "").strip()

    def resolve_cf_access_credentials(self) -> Tuple[str, str, bool]:
        """Return (client_id, client_secret, is_incomplete_pair) using uppercase env vars only."""
        client_id = (
            self.cf_access_client_id.strip()
            if isinstance(self.cf_access_client_id, str)
            else os.getenv("CF_ACCESS_CLIENT_ID", "").strip()
        )
        client_secret = (
            self.cf_access_client_secret.strip()
            if isinstance(self.cf_access_client_secret, str)
            else os.getenv("CF_ACCESS_CLIENT_SECRET", "").strip()
        )
        incomplete = bool(client_id) ^ bool(client_secret)
        return client_id, client_secret, incomplete

    def resolve_ingest_secret(self) -> str:
        if isinstance(self.ingest_secret, str) and self.ingest_secret.strip():
            return self.ingest_secret.strip()
        return os.getenv("SISU_INGEST_SECRET", "").strip()

    def resolve_tenant_key(self, host: Optional[str] = None) -> str:
        _ = host
        if self.tenant_key and self.tenant_key.strip():
            return self.tenant_key.strip()
        for env_name in ("SISU_TENANT_KEY", "OUBLIETTE_TENANT_KEY", "TENANT_KEY"):
            env_key = os.getenv(env_name, "").strip()
            if env_key:
                return env_key
        return ""

    def resolve_sandbox_url(self) -> str:
        if self.sandbox_url is None or self.sandbox_url == DEFAULT_SANDBOX_URL:
            return os.getenv("SANDBOX_URL", "").strip() or DEFAULT_SANDBOX_URL
        return self.sandbox_url.strip()

    def resolve_cursor_secret(self, host: Optional[str] = None) -> str:
        _ = host
        if isinstance(self.cursor_secret, str) and self.cursor_secret.strip():
            return self.cursor_secret.strip()
        for env_name in ("SISU_CURSOR_SECRET", "OUBLIETTE_CURSOR_SECRET"):
            env_val = os.getenv(env_name, "").strip()
            if env_val:
                return env_val
        return _DEFAULT_CURSOR_SECRET

    def resolve_schema_profile(self) -> str:
        if isinstance(self.schema_profile, str) and self.schema_profile.strip():
            return normalize_schema_profile(self.schema_profile)
        for env_name in ("OUBLIETTE_SCHEMA_PROFILE", "SISU_SCHEMA_PROFILE"):
            env_val = os.getenv(env_name, "").strip()
            if env_val:
                return normalize_schema_profile(env_val)
        return DEFAULT_SCHEMA_PROFILE

    def resolve_canary_enabled(self) -> bool:
        return bool(self.canary_enabled)

    def resolve_canary_secret(self, host: Optional[str] = None) -> str:
        if isinstance(self.canary_secret, str) and self.canary_secret.strip():
            return self.canary_secret.strip()
        env_val = os.getenv("SISU_CANARY_SECRET", "").strip()
        if env_val:
            return env_val
        return self.resolve_cursor_secret(host=host)

    def resolve_drift_strength(self) -> float:
        if self.drift_strength is not None:
            try:
                val = float(self.drift_strength)
                if math.isfinite(val):
                    return max(0.0, min(0.5, val))
            except (TypeError, ValueError):
                pass
        env_val = os.getenv("DRIFT_STRENGTH", "").strip()
        if env_val:
            try:
                val = float(env_val)
                if math.isfinite(val):
                    return max(0.0, min(0.5, val))
            except ValueError:
                pass
        return DEFAULT_DRIFT_STRENGTH

    def resolve_decoy_brand_name(self, host: Optional[str] = None) -> str:
        if isinstance(self.decoy_brand_name, str) and self.decoy_brand_name.strip():
            return self.decoy_brand_name.strip()
        env_val = os.getenv("DECOY_BRAND_NAME", "").strip()
        if env_val:
            return env_val
        return _derive_brand_from_host(host)

    def resolve_telemetry_decoy_style(self) -> str:
        raw = (
            self.telemetry_decoy_style
            if isinstance(self.telemetry_decoy_style, str) and self.telemetry_decoy_style.strip()
            else os.getenv("TELEMETRY_DECOY_STYLE", "")
        )
        candidate = raw.strip().lower() if raw else DEFAULT_TELEMETRY_DECOY_STYLE
        if candidate in VALID_TELEMETRY_DECOY_STYLES:
            return candidate
        return DEFAULT_TELEMETRY_DECOY_STYLE

    def resolve_decoy_api_version(self) -> str:
        if isinstance(self.decoy_api_version, str) and self.decoy_api_version.strip():
            return self.decoy_api_version.strip()
        env_val = os.getenv("DECOY_API_VERSION", "").strip()
        return env_val or DEFAULT_DECOY_API_VERSION

    def resolve_decoy_latency_jitter_ms(self) -> int:
        raw: Any = self.decoy_latency_jitter_ms
        if raw is None:
            env_val = os.getenv("DECOY_LATENCY_JITTER_MS", "").strip()
            raw = env_val if env_val else DEFAULT_DECOY_LATENCY_JITTER_MS
        try:
            val = int(raw)
        except (TypeError, ValueError):
            return DEFAULT_DECOY_LATENCY_JITTER_MS
        return max(0, min(10_000, val))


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


def encode_compact_cursor(
    page: int,
    epoch: int,
    secret: Optional[str] = None,
) -> str:
    """Encode compact cursor state as base64url({"p": <page>, "t": <epoch>, "s": <8-byte-hmac-tag>})."""
    key = _resolve_cursor_key_bytes(secret)
    safe_page = max(1, int(page))
    safe_epoch = max(1, int(epoch))
    mac8 = hmac.new(key, f"{safe_page}:{safe_epoch}".encode("utf-8"), hashlib.sha256).digest()[:8]
    s_tag = base64.urlsafe_b64encode(mac8).rstrip(b"=").decode("ascii")
    payload = json.dumps(
        {"p": safe_page, "t": safe_epoch, "s": s_tag},
        separators=(",", ":"),
        sort_keys=False,
    ).encode("utf-8")
    return base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")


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
    host: Optional[str] = None,
) -> Optional[StickyCursorState]:
    """Verify HMAC-SHA256 in constant time and decode compact JSON or v2 sticky cursor tokens."""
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

    key = _resolve_cursor_key_bytes(secret)

    # Compact v1.7.0 JSON cursor: {"p": <page>, "t": <epoch>, "s": <8-byte-hmac-tag>}
    if raw.startswith(b"{"):
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            return None
        if not isinstance(obj, dict):
            return None
        p_val = obj.get("p")
        t_val = obj.get("t")
        s_val = obj.get("s")
        if (
            not isinstance(p_val, int)
            or isinstance(p_val, bool)
            or not isinstance(t_val, int)
            or isinstance(t_val, bool)
            or not isinstance(s_val, str)
            or p_val < 1
            or p_val > 10_000_000
            or t_val <= 0
        ):
            return None
        expected_mac8 = hmac.new(
            key, f"{p_val}:{t_val}".encode("utf-8"), hashlib.sha256
        ).digest()[:8]
        expected_tag = base64.urlsafe_b64encode(expected_mac8).rstrip(b"=").decode("ascii")
        if not hmac.compare_digest(s_val, expected_tag):
            return None
        sid_digest = hashlib.sha256(f"compact:{p_val}:{t_val}".encode("utf-8")).digest()
        region = resolve_host_region(host) if (host and host.strip()) else "us-central-1"
        return StickyCursorState(
            session_id=sid_digest[:4].hex(),
            schema_idx=0,
            region=region,
            page=p_val,
            ts_ms=t_val * 1000,
        )

    if len(raw) < 18 or raw[-17:-16] != b"\x1f":
        return None

    state_bytes = raw[:-17]
    provided_mac = raw[-16:]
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
    tenant_id: Optional[str] = None,
    route_key: str = "/",
    daily_bucket: Optional[str] = None,
) -> Tuple[StickyCursorState, bool]:
    """Decode and advance a valid incoming cursor, or mint a deterministic hop-1 sticky state."""
    bucket = daily_bucket or _daily_bucket()
    eff_tenant = (tenant_id or "default").strip() or "default"
    norm_route = _normalize_clean_path(route_key)
    base_seed_str = (
        session_seed.strip()
        if isinstance(session_seed, str) and session_seed.strip()
        else f"{eff_tenant}:{norm_route}:{bucket}:{_normalize_host_seed(host)}"
    )
    entropy = hashlib.sha256(base_seed_str.encode("utf-8")).digest()
    deterministic_sid = entropy[:4].hex()

    decoded = verify_and_decode_cursor(cursor, secret=secret, host=host)
    if decoded is not None:
        next_page = decoded.page + 1
        step_digest = hashlib.sha256(
            f"step:{eff_tenant}:{norm_route}:{next_page}:{'tel' if is_telemetry else 'api'}".encode(
                "utf-8"
            )
        ).digest()
        if is_telemetry:
            delta_s = 15 + (int.from_bytes(step_digest[:2], "big") % 45)
            next_ts_ms = decoded.ts_ms + delta_s * 1000
        else:
            delta_s = 1800 + (int.from_bytes(step_digest[:2], "big") % 1800)
            next_ts_ms = max(1_000_000_000_000, decoded.ts_ms - delta_s * 1000)
        return (
            StickyCursorState(
                session_id=deterministic_sid if not session_seed else decoded.session_id,
                schema_idx=(entropy[4] % 3) if not session_seed else decoded.schema_idx,
                region=decoded.region,
                page=next_page,
                ts_ms=next_ts_ms,
            ),
            True,
        )

    schema_idx = entropy[4] % 3
    region = resolve_host_region(host) if (host and host.strip()) else ("iad-01" if is_telemetry else _DECOY_REGIONS[entropy[5] % len(_DECOY_REGIONS)])
    offset_s = 120 + (int.from_bytes(entropy[6:8], "big") % 3600)
    ts_ms = (_daily_bucket_base_epoch(bucket) - offset_s) * 1000

    return (
        StickyCursorState(
            session_id=deterministic_sid,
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
    cursor_token = encode_compact_cursor(
        page=state.page,
        epoch=max(1, state.ts_ms // 1000),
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


def build_neutral_paginated_fallback(
    request_path: str = "/",
    secret: Optional[str] = None,
    cursor: Optional[str] = None,
    host: Optional[str] = None,
) -> Dict[str, Any]:
    """Return a neutral O(1) paginated fallback payload for upstream errors or rate limits."""
    _ = request_path
    state, _ = _resolve_sticky_state(
        cursor=cursor,
        is_telemetry=False,
        secret=secret,
        host=host,
    )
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
        "records": [],
        "pagination": {
            "next_page_token": cursor_token,
            "has_more": False,
        },
    }


def _dh_unit_float(digest: bytes, offset: int) -> float:
    return int.from_bytes(digest[offset : offset + 4], "big") / 4294967295.0


def _dh_apply_drift(base_value: float, digest: bytes, offset: int, drift_strength: float) -> float:
    if drift_strength <= 0.0:
        return round(base_value, 4)
    signed = (_dh_unit_float(digest, offset) * 2.0) - 1.0
    drifted = base_value * (1.0 + signed * drift_strength)
    return round(drifted, 4) if math.isfinite(drifted) else round(base_value, 4)


def _build_profile_decoy_payload(
    profile: str,
    clean_path: str,
    state: StickyCursorState,
    cursor_token: str,
    next_url: str,
    h_base: str,
    top_ts_iso: str,
    item_timestamps: List[str],
    count: int,
    start_offset: int,
    tenant_id: str,
    canary_enabled: bool,
    canary_secret: Optional[str],
    drift_strength: float,
) -> Dict[str, Any]:
    items: List[Dict[str, Any]] = []
    eff_tenant = tenant_id or "default"
    eff_drift = max(0.0, min(0.5, float(drift_strength)))
    cat_list = ("compute-nodes", "edge-routing", "object-storage", "telemetry-ingest", "identity-vault")
    adj_list = ("Managed", "Dedicated", "Regional", "Enterprise", "Elastic")
    noun_list = ("Gateway Tier", "Relay Cluster", "Archive Bucket", "Audit Stream", "Session Broker")
    currencies = ("USD", "EUR", "GBP")
    statuses = ("settled", "cleared", "reconciled")
    metrics = ("api.gateway.latency", "edge.cache.hit_latency", "auth.token.verify_time", "ingest.pipeline.flush")

    for idx in range(count):
        seq = start_offset + idx + 1
        d = hashlib.sha256(
            f"dh:{eff_tenant}:{state.session_id}:{state.page}:{idx}:{profile}:{clean_path}".encode("utf-8")
        ).digest()
        if canary_enabled:
            acct_ref = generate_canary_id(canary_secret, eff_tenant, "acct", seq)
            reference_id = generate_canary_id(canary_secret, eff_tenant, "ref", seq)
            external_ref = generate_canary_id(canary_secret, eff_tenant, "ext", seq)
            trace_code = generate_canary_id(canary_secret, eff_tenant, "trc", seq)
        else:
            acct_ref = f"acct_{seq:04x}_{d[:6].hex()}"
            reference_id = f"ref_{seq:04x}_{d[2:8].hex()}"
            external_ref = f"ext_{seq:04x}_{d[4:10].hex()}"
            trace_code = f"trc_{seq:04x}_{d[6:12].hex()}"

        if profile == "catalog":
            cat_idx = d[0] % len(cat_list)
            if eff_drift >= 0.15 and (d[1] % 5 == 0):
                cat_idx = (cat_idx + 1) % len(cat_list)
            list_price = _non_round_amount(d, 2, 24.0, 444.0)
            discount_pct = round(1.25 + _dh_unit_float(d, 6) * 23.5, 2)
            net_price = round(max(0.01, _dh_apply_drift(list_price * (1.0 - discount_pct / 100.0), d, 10, eff_drift)), 2)
            items.append(
                {
                    "id": f"cat_{_base62_from_bytes(d[:10], 10)}",
                    "sku": f"SKU-{seq:05d}",
                    "title": f"{adj_list[d[15] % len(adj_list)]} {noun_list[d[16] % len(noun_list)]}",
                    "category": cat_list[cat_idx],
                    "currency": "USD",
                    "list_price": list_price,
                    "discount_pct": discount_pct,
                    "net_price": net_price,
                    "stock_level": int(15 + (d[14] % 480)),
                    "warehouse_region": state.region,
                    "created_at": item_timestamps[idx],
                    "updated_at": item_timestamps[idx],
                    "acct_ref": acct_ref,
                    "reference_id": reference_id,
                    "external_ref": external_ref,
                    "trace_code": trace_code,
                }
            )
        elif profile == "ledger":
            gross = _non_round_amount(d, 2, 120.0, 4920.0)
            fee_rate = 0.015 + _dh_unit_float(d, 6) * 0.02
            fee_amount = round(max(0.01, _dh_apply_drift(gross * fee_rate, d, 10, eff_drift)), 2)
            items.append(
                {
                    "entry_id": f"ldg_{_base62_from_bytes(d[:10], 10)}",
                    "sequence": seq,
                    "account_code": f"GL-{4000 + (d[14] % 900)}",
                    "currency": currencies[d[15] % len(currencies)],
                    "gross_amount": gross,
                    "fee_amount": fee_amount,
                    "net_amount": round(max(0.01, gross - fee_amount), 2),
                    "settlement_status": statuses[d[16] % len(statuses)],
                    "region": state.region,
                    "created_at": item_timestamps[idx],
                    "posted_at": item_timestamps[idx],
                    "acct_ref": acct_ref,
                    "reference_id": reference_id,
                    "external_ref": external_ref,
                    "trace_code": trace_code,
                }
            )
        elif profile == "metrics-series":
            p50 = round(8.13 + _dh_unit_float(d, 2) * 35.0, 2)
            p95 = round(max(p50, _dh_apply_drift(p50 * 2.1, d, 6, eff_drift)), 2)
            p99 = round(max(p95, _dh_apply_drift(p95 * 1.35, d, 10, eff_drift)), 2)
            err_rate = round(max(0.0, min(1.0, _dh_apply_drift(0.004 + _dh_unit_float(d, 14) * 0.01, d, 18, eff_drift))), 5)
            items.append(
                {
                    "series_id": f"ser_{_base62_from_bytes(d[:10], 10)}",
                    "sequence": seq,
                    "metric_name": metrics[d[22] % len(metrics)],
                    "unit": "ms",
                    "window_sec": 60,
                    "p50_ms": p50,
                    "p95_ms": p95,
                    "p99_ms": p99,
                    "error_rate": err_rate,
                    "region": state.region,
                    "created_at": item_timestamps[idx],
                    "sampled_at": item_timestamps[idx],
                    "acct_ref": acct_ref,
                    "reference_id": reference_id,
                    "external_ref": external_ref,
                    "trace_code": trace_code,
                }
            )
        else:
            unit_price = _non_round_amount(d, 2, 18.0, 268.0)
            tax_rate = round(0.05 + _dh_unit_float(d, 6) * 0.08, 4)
            total_amount = round(max(0.01, _dh_apply_drift(unit_price * (1.0 + tax_rate), d, 10, eff_drift)), 2)
            items.append(
                {
                    "id": f"rec_{_base62_from_bytes(d[:10], 10)}",
                    "code": f"REC-{seq:04d}",
                    "sequence": seq,
                    "account_name": _ENTITY_NAMES[d[17] % len(_ENTITY_NAMES)],
                    "status": "active" if (d[18] % 7) else "pending_review",
                    "unit_price": unit_price,
                    "tax_rate": tax_rate,
                    "total_amount": total_amount,
                    "region": state.region,
                    "created_at": item_timestamps[idx],
                    "updated_at": item_timestamps[idx],
                    "acct_ref": acct_ref,
                    "reference_id": reference_id,
                    "external_ref": external_ref,
                    "trace_code": trace_code,
                }
            )

    key_map = {
        "generic-api": "records",
        "catalog": "items",
        "ledger": "entries",
        "metrics-series": "series",
    }
    return {
        "object": "list",
        "status": "ok",
        "request_id": f"req_{_base62_from_bytes(bytes.fromhex(h_base[:20]), 12)}",
        "schema_profile": profile,
        "region": state.region,
        "request_timestamp": top_ts_iso,
        "generated_at": top_ts_iso,
        key_map[profile]: items,
        "has_more": True,
        "next_cursor": cursor_token,
        "limit": count,
        "pagination": {
            "page": state.page,
            "page_size": count,
            "has_more": True,
            "next_page_token": cursor_token,
            "next_url": next_url,
        },
    }


def _is_export_records_path(path: str) -> bool:
    normalized = _normalize_clean_path(path).lower()
    return normalized == "/api/v1/export/records" or normalized.startswith("/api/v1/export/")


def _is_records_list_path(path: str) -> bool:
    normalized = _normalize_clean_path(path).lower()
    return normalized in ("/api/v1/records", "/") or normalized.startswith("/api/v1/records/")


def _extract_part_from_query_bytes(query_bytes: bytes) -> Optional[int]:
    query_str = query_bytes.decode("latin-1") if query_bytes else ""
    if not query_str:
        return None
    parsed = parse_qs(query_str, keep_blank_values=False)
    vals = parsed.get("part")
    if vals and vals[0].strip():
        try:
            return max(1, int(vals[0].strip()))
        except ValueError:
            return 1
    return None


def _build_realistic_records_list(
    *,
    clean_path: str,
    state: StickyCursorState,
    count: int,
    start_offset: int,
    item_timestamps: List[str],
    eff_tenant: str,
    canary_enabled: bool,
    eff_canary_secret: Optional[str],
) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    currencies = ("USD", "EUR", "GBP")
    for idx in range(count):
        seq = start_offset + idx + 1
        d = hashlib.sha256(
            f"rec:{eff_tenant}:{state.session_id}:{state.page}:{idx}:{clean_path}".encode("utf-8")
        ).digest()
        rec_obj: Dict[str, Any] = {
            "id": f"rec_{_base62_from_bytes(d[:10], 10)}",
            "object": "record",
            "sequence": seq,
            "account_name": _ENTITY_NAMES[d[10] % len(_ENTITY_NAMES)],
            "category": _RECORD_CATEGORIES[d[11] % len(_RECORD_CATEGORIES)],
            "currency": currencies[d[12] % len(currencies)],
            "amount": _non_round_amount(d, 13, 28.0, 4850.0),
            "status": _RECORD_STATUSES[d[17] % len(_RECORD_STATUSES)],
            "region": state.region,
            "created_at": item_timestamps[idx],
        }
        if canary_enabled:
            rec_obj["reference_id"] = generate_canary_id(eff_canary_secret, eff_tenant, "ref", seq)
            rec_obj["external_ref"] = generate_canary_id(eff_canary_secret, eff_tenant, "ext", seq)
            rec_obj["trace_code"] = generate_canary_id(eff_canary_secret, eff_tenant, "trc", seq)
        records.append(rec_obj)
    return records


def build_export_decoy_payload(
    request_path: str = "/api/v1/export/records",
    session_seed: Optional[str] = None,
    secret: Optional[str] = None,
    cursor: Optional[str] = None,
    part: Optional[int] = None,
    host: Optional[str] = None,
    tenant_id: Optional[str] = None,
    canary_enabled: bool = True,
    canary_secret: Optional[str] = None,
    api_version: str = DEFAULT_DECOY_API_VERSION,
) -> Dict[str, Any]:
    """Build an async export job manifest or batch-chunk records for /api/v1/export/records."""
    clean_path = _normalize_clean_path(request_path)
    eff_tenant = (tenant_id or "default").strip() or "default"
    eff_canary_secret = canary_secret if canary_secret is not None else secret
    state, was_valid_cursor = _resolve_sticky_state(
        cursor=cursor,
        session_seed=session_seed,
        is_telemetry=False,
        secret=secret,
        host=host,
        tenant_id=eff_tenant,
        route_key=clean_path,
    )
    job_digest = hashlib.sha256(
        f"export-job:{eff_tenant}:{state.session_id}:{clean_path}".encode("utf-8")
    ).digest()
    export_id = f"exp_{_base62_from_bytes(job_digest[:10], 10)}"
    cursor_token, _ = _build_continuation_url(
        path=clean_path,
        state=state,
        secret=secret,
    )

    if part is None and not was_valid_cursor and not cursor:
        created_ms = max(1_000_000_000_000, state.ts_ms - 184_000)
        completed_ms = state.ts_ms - 12_000
        expires_ms = completed_ms + 86_400_000
        row_count = 3100 + (int.from_bytes(job_digest[10:12], "big") % 4800)
        if row_count % 100 == 0:
            row_count += 37
        byte_size = row_count * (312 + (job_digest[12] % 64))
        manifest: Dict[str, Any] = {
            "id": export_id,
            "object": "export_job",
            "format": "jsonl",
            "status": "completed",
            "row_count": row_count,
            "byte_size": byte_size,
            "created_at": _format_utc_iso_ms(created_ms),
            "completed_at": _format_utc_iso_ms(completed_ms),
            "expires_at": _format_utc_iso_ms(expires_ms),
            "checksum_sha256": hashlib.sha256(f"chk:{export_id}:{row_count}".encode("utf-8")).hexdigest(),
            "download_url": f"{clean_path}?part=1&cursor={cursor_token}",
            "next_cursor": cursor_token,
            "region": state.region,
            "api_version": api_version,
        }
        if canary_enabled:
            manifest["reference_id"] = generate_canary_id(eff_canary_secret, eff_tenant, "ref", 1)
            manifest["external_ref"] = generate_canary_id(eff_canary_secret, eff_tenant, "ext", 1)
            manifest["trace_code"] = generate_canary_id(eff_canary_secret, eff_tenant, "trc", 1)
        return manifest

    eff_part = max(1, int(part)) if part is not None else state.page
    count = _page_item_count(state.session_id, eff_part, clean_path)
    start_offset = _page_start_offset(state.session_id, eff_part, clean_path)
    item_timestamps: List[str] = []
    running_ts_ms = state.ts_ms
    for idx in range(count):
        item_ts_digest = hashlib.sha256(
            f"exp-ts:{state.session_id}:{eff_part}:{idx}".encode("utf-8")
        ).digest()
        item_delta_ms = 1_500 + (int.from_bytes(item_ts_digest[:2], "big") % 4_500)
        running_ts_ms = max(1_000_000_000_000, running_ts_ms - item_delta_ms)
        item_timestamps.append(_format_utc_iso_ms(running_ts_ms))

    records = _build_realistic_records_list(
        clean_path=clean_path,
        state=state,
        count=count,
        start_offset=start_offset,
        item_timestamps=item_timestamps,
        eff_tenant=eff_tenant,
        canary_enabled=canary_enabled,
        eff_canary_secret=eff_canary_secret,
    )
    return {
        "object": "list",
        "export_id": export_id,
        "part": eff_part,
        "format": "jsonl",
        "data": records,
        "has_more": True,
        "next_cursor": cursor_token,
        "next_url": f"{clean_path}?part={eff_part + 1}&cursor={cursor_token}",
        "limit": count,
        "request_timestamp": _format_utc_iso_ms(state.ts_ms),
        "region": state.region,
        "api_version": api_version,
    }


def build_polymorphic_decoy_payload(
    request_path: str = "/",
    session_seed: Optional[str] = None,
    step: int = 0,
    secret: Optional[str] = None,
    cursor: Optional[str] = None,
    host: Optional[str] = None,
    schema_profile: Optional[str] = None,
    tenant_id: Optional[str] = None,
    canary_enabled: bool = True,
    canary_secret: Optional[str] = None,
    drift_strength: float = DEFAULT_DRIFT_STRENGTH,
    api_version: str = DEFAULT_DECOY_API_VERSION,
) -> Dict[str, Any]:
    """Build a strict RFC-8259 polymorphic business-domain JSON decoy payload."""
    _ = step
    clean_path = _normalize_clean_path(request_path)
    eff_tenant = (tenant_id or "default").strip() or "default"
    eff_canary_secret = canary_secret if canary_secret is not None else secret
    state, was_valid_cursor = _resolve_sticky_state(
        cursor=cursor,
        session_seed=session_seed,
        is_telemetry=False,
        secret=secret,
        host=host,
        tenant_id=eff_tenant,
        route_key=clean_path,
    )
    path_slug = _extract_path_slug(clean_path)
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
        item_delta_ms = 2_100 + (int.from_bytes(item_ts_digest[:2], "big") % 12_000)
        running_ts_ms = max(1_000_000_000_000, running_ts_ms - item_delta_ms)
        item_timestamps.append(_format_utc_iso_ms(running_ts_ms))

    if schema_profile is not None:
        norm_profile = normalize_schema_profile(schema_profile)
        payload = _build_profile_decoy_payload(
            profile=norm_profile,
            clean_path=clean_path,
            state=state,
            cursor_token=cursor_token,
            next_url=next_url,
            h_base=h_base,
            top_ts_iso=top_ts_iso,
            item_timestamps=item_timestamps,
            count=count,
            start_offset=start_offset,
            tenant_id=eff_tenant,
            canary_enabled=canary_enabled,
            canary_secret=eff_canary_secret,
            drift_strength=drift_strength,
        )
        payload["api_version"] = api_version
        return payload

    if _is_records_list_path(clean_path) or state.schema_idx == 0:
        records = _build_realistic_records_list(
            clean_path=clean_path,
            state=state,
            count=count,
            start_offset=start_offset,
            item_timestamps=item_timestamps,
            eff_tenant=eff_tenant,
            canary_enabled=canary_enabled,
            eff_canary_secret=eff_canary_secret,
        )
        return {
            "object": "list",
            "data": records,
            "has_more": True,
            "next_cursor": cursor_token,
            "next_url": next_url,
            "limit": count,
            "request_timestamp": top_ts_iso,
            "request_id": f"req_{_base62_from_bytes(page_digest[:10], 10)}",
            "region": state.region,
            "api_version": api_version,
        }

    if state.schema_idx == 1:
        session_digest = hashlib.sha256(f"seq:{state.session_id}".encode("utf-8")).digest()
        base_seq = 10_000 + (int.from_bytes(session_digest[:3], "big") % 500_000)
        items: List[Dict[str, Any]] = []
        for idx in range(count):
            seq = start_offset + idx + 1
            d = hashlib.sha256(
                f"itm:{state.session_id}:{state.page}:{idx}:{clean_path}".encode("utf-8")
            ).digest()
            item_obj: Dict[str, Any] = {
                "id": f"itm_{_base62_from_bytes(d[:10], 10)}",
                "object": "item",
                "stream": path_slug,
                "account_name": _ENTITY_NAMES[d[10] % len(_ENTITY_NAMES)],
                "amount": _non_round_amount(d, 11, 14.0, 2400.0),
                "sequence": base_seq + seq - 1,
                "status": _RECORD_STATUSES[d[15] % len(_RECORD_STATUSES)],
                "region": state.region,
                "created_at": item_timestamps[idx],
            }
            if canary_enabled:
                item_obj["reference_id"] = generate_canary_id(eff_canary_secret, eff_tenant, "ref", seq)
                item_obj["external_ref"] = generate_canary_id(eff_canary_secret, eff_tenant, "ext", seq)
                item_obj["trace_code"] = generate_canary_id(eff_canary_secret, eff_tenant, "trc", seq)
            items.append(item_obj)
        self_base = "/api/v1/records" if clean_path == "/" else clean_path
        self_url = (
            f"{self_base}?cursor={cursor.strip()}"
            if was_valid_cursor and isinstance(cursor, str) and cursor.strip()
            else self_base
        )
        return {
            "object": "list",
            "ok": True,
            "correlation_id": f"cor_{_base62_from_bytes(page_digest[:10], 10)}",
            "region": state.region,
            "request_timestamp": top_ts_iso,
            "items": items,
            "limit": count,
            "has_more": True,
            "page": state.page,
            "next_cursor": cursor_token,
            "api_version": api_version,
            "links": {
                "self": self_url,
                "next": next_url,
            },
        }

    snapshots: List[Dict[str, Any]] = []
    for idx in range(count):
        seq = start_offset + idx + 1
        d = hashlib.sha256(
            f"snp:{state.session_id}:{state.page}:{idx}:{clean_path}".encode("utf-8")
        ).digest()
        snap_obj: Dict[str, Any] = {
            "id": f"snp_{_base62_from_bytes(d[:10], 10)}",
            "object": "snapshot",
            "partition": f"{path_slug}-p{seq:03d}",
            "account_name": _ENTITY_NAMES[d[10] % len(_ENTITY_NAMES)],
            "amount": _non_round_amount(d, 11, 45.0, 6200.0),
            "sequence": seq,
            "status": _RECORD_STATUSES[d[15] % len(_RECORD_STATUSES)],
            "region": state.region,
            "created_at": item_timestamps[idx],
        }
        if canary_enabled:
            snap_obj["reference_id"] = generate_canary_id(eff_canary_secret, eff_tenant, "ref", seq)
            snap_obj["external_ref"] = generate_canary_id(eff_canary_secret, eff_tenant, "ext", seq)
            snap_obj["trace_code"] = generate_canary_id(eff_canary_secret, eff_tenant, "trc", seq)
        snapshots.append(snap_obj)
    return {
        "object": "list",
        "result": "success",
        "trace_id": f"trc_{_base62_from_bytes(page_digest[:10], 10)}",
        "region": state.region,
        "request_timestamp": top_ts_iso,
        "snapshots": snapshots,
        "limit": count,
        "has_more": True,
        "page": state.page,
        "next_cursor": cursor_token,
        "next_url": next_url,
        "api_version": api_version,
    }


def build_fallback_rgp_payload(
    shunt_reason: str = "silent_shunt",
    request_path: str = "/",
    session_seed: Optional[str] = None,
    step: int = 0,
    secret: Optional[str] = None,
    cursor: Optional[str] = None,
    host: Optional[str] = None,
    schema_profile: Optional[str] = None,
    tenant_id: Optional[str] = None,
    canary_enabled: bool = True,
    canary_secret: Optional[str] = None,
    drift_strength: float = DEFAULT_DRIFT_STRENGTH,
    api_version: str = DEFAULT_DECOY_API_VERSION,
) -> Dict[str, Any]:
    """Backward-compatible entry point returning a polymorphic business-domain decoy payload."""
    _ = shunt_reason
    return build_polymorphic_decoy_payload(
        request_path=request_path,
        session_seed=session_seed,
        step=step,
        secret=secret,
        cursor=cursor,
        host=host,
        schema_profile=schema_profile,
        tenant_id=tenant_id,
        canary_enabled=canary_enabled,
        canary_secret=canary_secret,
        drift_strength=drift_strength,
        api_version=api_version,
    )


def build_dashboard_decoy_html(
    request_path: str = "/dashboard",
    session_seed: Optional[str] = None,
    secret: Optional[str] = None,
    cursor: Optional[str] = None,
    host: Optional[str] = None,
    brand_name: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> str:
    """Build a minimal SSO / Workspace Sign-In HTML shell for shunted /dashboard probes."""
    clean_path = _normalize_clean_path(request_path)
    state, _ = _resolve_sticky_state(
        cursor=cursor,
        session_seed=session_seed,
        is_telemetry=False,
        secret=secret,
        host=host,
        tenant_id=tenant_id,
        route_key=clean_path,
    )
    state_token = encode_compact_cursor(
        page=state.page,
        epoch=max(1, state.ts_ms // 1000),
        secret=secret,
    )
    csrf_key = _resolve_cursor_key_bytes(secret)
    csrf_token = hmac.new(
        csrf_key,
        f"csrf:{state.session_id}:{state.page}:{state.region}:{clean_path}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:32]
    resolved_brand = (brand_name or "").strip() or _derive_brand_from_host(host)
    escaped_brand = html.escape(resolved_brand, quote=True)
    escaped_redirect = html.escape(clean_path, quote=True)
    escaped_state = html.escape(state_token, quote=True)
    escaped_csrf = html.escape(csrf_token, quote=True)
    escaped_region = html.escape(state.region, quote=True)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"  <title>{escaped_brand} Sign In</title>\n"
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
        f"    <h1>{escaped_brand}</h1>\n"
        "    <p>Sign in with your organisation credentials to continue.</p>\n"
        '    <form method="post" action="/auth/session">\n'
        f'      <input type="hidden" name="csrf_token" value="{escaped_csrf}">\n'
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
    style: str = DEFAULT_TELEMETRY_DECOY_STYLE,
    api_version: str = DEFAULT_DECOY_API_VERSION,
    brand_name: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a synthetic status/telemetry JSON payload for shunted /telemetry probes."""
    clean_path = _normalize_clean_path(request_path)
    base_path = clean_path if _is_telemetry_path(clean_path) else "/telemetry"
    state, _ = _resolve_sticky_state(
        cursor=cursor,
        session_seed=session_seed,
        is_telemetry=True,
        secret=secret,
        host=host,
        tenant_id=tenant_id,
        route_key=base_path,
    )
    service_name = _derive_service_slug(brand_name=brand_name, host=host)
    series_digest = hashlib.sha256(
        f"telemetry:{state.session_id}:{state.page}:{base_path}".encode("utf-8")
    ).digest()
    cursor_token = encode_compact_cursor(
        page=state.page,
        epoch=max(1, state.ts_ms // 1000),
        secret=secret,
    )
    checked_at = _format_utc_iso_ms(state.ts_ms)
    norm_style = style.strip().lower() if isinstance(style, str) and style.strip() else DEFAULT_TELEMETRY_DECOY_STYLE
    if norm_style not in VALID_TELEMETRY_DECOY_STYLES:
        norm_style = DEFAULT_TELEMETRY_DECOY_STYLE

    if norm_style == "auth-shell":
        return {
            "service": service_name,
            "status": "authentication_required",
            "region": state.region,
            "api_version": api_version,
            "auth_methods": ["bearer", "sso"],
            "login_url": "/dashboard",
            "checked_at": checked_at,
        }

    if norm_style == "metrics-stub":
        return {
            "service": service_name,
            "status": "operational",
            "region": state.region,
            "api_version": api_version,
            "window_seconds": 300,
            "checked_at": checked_at,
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

    return {
        "service": service_name,
        "status": "operational",
        "region": state.region,
        "api_version": api_version,
        "uptime_pct": 99.98,
        "build": series_digest[:4].hex(),
        "checked_at": checked_at,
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


def _make_egress_sanitizing_send(
    send: Send,
    cf_access_configured: bool = False,
) -> Send:
    """Wrap ASGI send to strip X-Oubliette-* headers and detect CF Access rejections."""

    async def sanitized_send(message: Message) -> None:
        if message.get("type") == "http.response.start":
            status = int(message.get("status", 200))
            raw_headers = list(message.get("headers", []))
            if status in (301, 302, 303, 307, 308):
                loc = _get_header_value(raw_headers, b"location") or ""
                loc_host = _normalize_host_seed(urlsplit(loc).netloc)
                if loc_host == "cloudflareaccess.com" or loc_host.endswith(".cloudflareaccess.com"):
                    _warn_once(
                        "oubliette_cf_access_redirect",
                        "oubliette_cf_access_redirect",
                        status=status,
                        location_host=loc_host,
                        message="Origin redirected to Cloudflare Access login; verify CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET.",
                    )
            elif status in (401, 403) and cf_access_configured:
                _warn_once(
                    f"oubliette_cf_access_status_{status}",
                    "oubliette_cf_access_rejected",
                    status=status,
                    message=f"Origin returned HTTP {status} with Cloudflare Access configured.",
                )

            updated = dict(message)
            updated["headers"] = _strip_egress_oubliette_headers(raw_headers)
            await send(updated)
            return
        await send(message)

    return sanitized_send


async def _send_json_200(
    send: Send,
    payload: Dict[str, Any],
    extra_headers: Optional[Sequence[Tuple[bytes, bytes]]] = None,
    encoded_bytes: Optional[bytes] = None,
) -> None:
    encoded = (
        encoded_bytes
        if encoded_bytes is not None
        else json.dumps(payload, allow_nan=False, separators=(",", ":")).encode("utf-8")
    )
    sanitized_extra = _strip_egress_oubliette_headers(extra_headers) if extra_headers else []
    has_cache_control = any(k.lower() == b"cache-control" for k, _ in sanitized_extra)
    headers: List[Tuple[bytes, bytes]] = [
        (b"content-type", b"application/json; charset=utf-8"),
        (b"content-length", str(len(encoded)).encode("ascii")),
    ]
    if not has_cache_control:
        headers.append((b"cache-control", b"private, max-age=15"))
    if sanitized_extra:
        headers.extend(sanitized_extra)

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
    encoded_bytes: Optional[bytes] = None,
) -> None:
    encoded = encoded_bytes if encoded_bytes is not None else html_body.encode("utf-8")
    sanitized_extra = _strip_egress_oubliette_headers(extra_headers) if extra_headers else []
    has_cache_control = any(k.lower() == b"cache-control" for k, _ in sanitized_extra)
    headers: List[Tuple[bytes, bytes]] = [
        (b"content-type", b"text/html; charset=utf-8"),
        (b"content-length", str(len(encoded)).encode("ascii")),
    ]
    if not has_cache_control:
        headers.append((b"cache-control", b"no-store"))
    if sanitized_extra:
        headers.extend(sanitized_extra)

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


async def _post_signed_telemetry(
    ingest_url: str,
    tenant_id: str,
    ingest_secret: str,
    event_payload: Dict[str, Any],
    timeout_seconds: float,
) -> None:
    try:
        body_bytes = json.dumps(
            event_payload, allow_nan=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        timestamp = str(int(time.time()))
        nonce = secrets.token_hex(16)
        body_sha256 = hashlib.sha256(body_bytes).hexdigest()
        signing_input = f"{timestamp}.{nonce}.{body_sha256}".encode("utf-8")
        signature = hmac.new(
            ingest_secret.encode("utf-8"), signing_input, hashlib.sha256
        ).hexdigest()
        headers = {
            "content-type": "application/json",
            "x-sisu-tenant-id": tenant_id,
            "x-sisu-timestamp": timestamp,
            "x-sisu-nonce": nonce,
            "x-sisu-signature": signature,
        }
        async with httpx.AsyncClient(
            timeout=min(float(timeout_seconds), 2.5), follow_redirects=False
        ) as client:
            await client.post(ingest_url, headers=headers, content=body_bytes)
    except Exception:
        return


class OublietteDefangMiddleware:
    """Drop-in ASGI middleware (FastAPI, Starlette, Litestar, Django ASGI) for SiSu Oubliette."""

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
        self._shunt_limiter = _ShuntTokenBucket(self.config.resolve_edge_max_shunt_rps())

    def _attach_cf_access_headers_if_verified(
        self,
        headers: List[Tuple[bytes, bytes]],
        request_host: Optional[str],
    ) -> bool:
        cf_id, cf_secret, incomplete = self.config.resolve_cf_access_credentials()
        if incomplete:
            _warn_once(
                "oubliette_cf_access_incomplete_pair",
                "oubliette_cf_access_incomplete_pair",
                message="Both CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET must be non-empty; skipping attachment.",
            )
            return False
        if not cf_id or not cf_secret:
            return False

        origin_url = self.config.resolve_origin_url()
        if not origin_url:
            return False
        origin_host = _normalize_host_seed(urlsplit(origin_url).netloc)
        req_host = _normalize_host_seed(request_host)
        if not origin_host or not req_host:
            return False
        if not hmac.compare_digest(origin_host.encode("utf-8"), req_host.encode("utf-8")):
            return False

        filtered = [
            (n, v)
            for n, v in headers
            if n.lower() not in (b"cf-access-client-id", b"cf-access-client-secret")
        ]
        headers[:] = filtered
        headers.append((b"cf-access-client-id", cf_id.encode("latin-1")))
        headers.append((b"cf-access-client-secret", cf_secret.encode("latin-1")))
        return True

    def _schedule_telemetry(
        self,
        scope: Scope,
        headers: Sequence[Tuple[bytes, bytes]],
        mode: str,
        action: str,
        reason: str,
        decoy_execution: str,
    ) -> None:
        sandbox_base = self.config.resolve_sandbox_url().rstrip("/")
        tenant_id = self.config.resolve_tenant_key()
        ingest_secret = self.config.resolve_ingest_secret()
        if not sandbox_base or not tenant_id or not ingest_secret:
            return

        event = scrub_telemetry_event(
            method=str(scope.get("method", "GET")),
            path=str(scope.get("path", "/")),
            query_bytes=bytes(scope.get("query_string", b"")),
            headers=headers,
            client_ip=_extract_client_ip(scope, headers),
            host=_get_header_value(headers, b"host") or "",
            mode=mode,
            action=action,
            reason=reason,
            decoy_execution=decoy_execution,
        )
        ingest_url = f"{sandbox_base}/api/v1/ingest/events"
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(
            _post_signed_telemetry(
                ingest_url=ingest_url,
                tenant_id=tenant_id,
                ingest_secret=ingest_secret,
                event_payload=event,
                timeout_seconds=self.config.sandbox_timeout_seconds,
            )
        )
        _BACKGROUND_TASKS.add(task)
        task.add_done_callback(_BACKGROUND_TASKS.discard)

    def _evaluate_auth(
        self,
        sanitized_headers: Sequence[Tuple[bytes, bytes]],
        request_host: Optional[str],
    ) -> Tuple[bool, Optional[str], str]:
        """Evaluate Bearer token or Cf-Access-Jwt-Assertion.

        Returns (is_authorized, failure_reason, failure_kind) where failure_kind is
        'missing', 'invalid', or 'ok'.
        """
        auth_header = _get_header_value(sanitized_headers, b"authorization")
        if auth_header:
            provided_token = _extract_bearer_token(auth_header)
            if not provided_token:
                return False, "malformed_authorization", "invalid"
            authorized_tokens = self.config.resolve_authorized_tokens(host=request_host)
            if not constant_time_secret_in(provided_token, authorized_tokens):
                return False, "invalid_bearer_token", "invalid"
            if self.config.expected_tenant_key:
                provided_tenant = _get_header_value(sanitized_headers, b"x-sisu-tenant-key")
                if provided_tenant is None:
                    provided_tenant = _get_header_value(sanitized_headers, b"x-2kket-tenant-key") or ""
                if not constant_time_secret_equals(provided_tenant, self.config.expected_tenant_key):
                    return False, "invalid_tenant_key", "tenant_mismatch"
            return True, None, "ok"

        cf_jwt = _get_header_value(sanitized_headers, b"cf-access-jwt-assertion")
        if cf_jwt is not None:
            jwt_ok, jwt_reason = _verify_cf_access_jwt_structure(
                cf_jwt,
                required_aud=self.config.cf_access_required_aud,
            )
            if not jwt_ok:
                return False, jwt_reason, "invalid"
            return True, None, "ok"

        return False, "missing_authorization", "missing"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        # 1. Untrusted Header Sanitization at ASGI scope level BEFORE auth/pass-through
        sanitized_headers, spoofed_detected = _strip_oubliette_headers(scope.get("headers", []))
        sanitized_scope: Scope = dict(scope)
        sanitized_scope["headers"] = sanitized_headers

        request_path = str(scope.get("path", "/"))
        request_host = _get_header_value(sanitized_headers, b"host")
        cf_attached = self._attach_cf_access_headers_if_verified(sanitized_headers, request_host)
        cf_id, cf_secret, _ = self.config.resolve_cf_access_credentials()
        egress_send = _make_egress_sanitizing_send(
            send,
            cf_access_configured=cf_attached or bool(cf_id and cf_secret),
        )

        effective_mode = self.config.resolve_mode()
        decoy_execution = self.config.resolve_decoy_execution()

        # 2. Shadow-log-only mode: observe & emit scrubbed telemetry, never block or shunt
        if effective_mode == "shadow-log-only":
            if spoofed_detected:
                self._schedule_telemetry(
                    sanitized_scope,
                    sanitized_headers,
                    effective_mode,
                    "shadow_would_shunt",
                    "spoofed_oubliette_header",
                    decoy_execution,
                )
            elif not _matches_path_prefix(request_path, self._pass_through_paths):
                is_auth, fail_reason, _ = self._evaluate_auth(sanitized_headers, request_host)
                if not is_auth and fail_reason:
                    self._schedule_telemetry(
                        sanitized_scope,
                        sanitized_headers,
                        effective_mode,
                        "shadow_would_shunt",
                        fail_reason,
                        decoy_execution,
                    )
            await self.app(sanitized_scope, receive, egress_send)
            return

        # 3. Spoofed X-Oubliette-* headers are ALWAYS silently shunted
        if spoofed_detected:
            await self._shunt_request(
                sanitized_scope,
                receive,
                egress_send,
                "spoofed_oubliette_header",
                mode=effective_mode,
                decoy_execution=decoy_execution,
            )
            return

        # 4. Allow pass-through and legacy exempt paths after header sanitization
        if _matches_path_prefix(request_path, self._pass_through_paths):
            await self.app(sanitized_scope, receive, egress_send)
            return

        is_lure = _matches_path_prefix(request_path, self._lure_paths)
        is_decoy_route = _is_dashboard_path(request_path) or _is_telemetry_path(request_path)
        is_shunt_route = is_lure or is_decoy_route
        is_auth_401_path = _matches_path_prefix(request_path, self._auth_401_paths)

        # 5. Web-selective mode filtering
        if effective_mode == "web-selective":
            crawler_nets = self.config.resolve_verified_crawler_networks()
            if crawler_nets and _ip_in_networks(
                _extract_client_ip(sanitized_scope, sanitized_headers),
                crawler_nets,
            ):
                await self.app(sanitized_scope, receive, egress_send)
                return

            protected_prefixes = self.config.resolve_protected_path_prefixes()
            is_protected = _matches_path_prefix(request_path, protected_prefixes)
            if not is_protected and not is_lure:
                if _is_html_navigation(sanitized_headers):
                    if not self.config.shunt_html_navigation:
                        await self.app(sanitized_scope, receive, egress_send)
                        return
                elif not self.config.shunt_html_navigation:
                    await self.app(sanitized_scope, receive, egress_send)
                    return

        # 6. Constant-time Bearer token / Cf-Access-Jwt-Assertion verification
        is_authorized, fail_reason, fail_kind = self._evaluate_auth(sanitized_headers, request_host)
        if not is_authorized:
            if fail_kind == "invalid":
                if not is_shunt_route and (self.config.auth_401_on_expired or is_auth_401_path):
                    self._schedule_telemetry(
                        sanitized_scope,
                        sanitized_headers,
                        effective_mode,
                        "auth_401",
                        fail_reason or "invalid_token",
                        decoy_execution,
                    )
                    await _send_json_401(egress_send)
                    return
            elif fail_kind == "missing":
                if is_auth_401_path and not is_shunt_route:
                    self._schedule_telemetry(
                        sanitized_scope,
                        sanitized_headers,
                        effective_mode,
                        "auth_401",
                        "missing_authorization",
                        decoy_execution,
                    )
                    await _send_json_401(egress_send)
                    return

            await self._shunt_request(
                sanitized_scope,
                receive,
                egress_send,
                fail_reason or "missing_authorization",
                mode=effective_mode,
                decoy_execution=decoy_execution,
            )
            return

        # 7. Authorized: attach X-Oubliette-Layer: Layer-0-Production internally on scope;
        # egress_send strips all X-Oubliette-* headers from the external HTTP response.
        sanitized_headers.append((b"x-oubliette-layer", PRODUCTION_LAYER_VALUE))
        await self.app(sanitized_scope, receive, egress_send)

    async def _send_route_shaped_decoy(
        self,
        send: Send,
        request_path: str,
        query_bytes: bytes,
        shunt_reason: str,
        host: Optional[str] = None,
        key_host: Optional[str] = None,
        neutral_only: bool = False,
        schema_profile: Optional[str] = None,
    ) -> None:
        incoming_cursor = _extract_cursor_from_query_bytes(query_bytes)
        incoming_part = _extract_part_from_query_bytes(query_bytes)
        eff_key_host = key_host if key_host is not None else host
        cursor_secret = self.config.resolve_cursor_secret(host=eff_key_host)
        tenant_id = self.config.resolve_tenant_key(host=eff_key_host)
        api_version = self.config.resolve_decoy_api_version()
        brand_name = self.config.resolve_decoy_brand_name(host=host)
        telemetry_style = self.config.resolve_telemetry_decoy_style()

        is_tel = _is_telemetry_path(request_path)
        state, _ = _resolve_sticky_state(
            cursor=incoming_cursor,
            is_telemetry=is_tel,
            secret=cursor_secret,
            host=host,
            tenant_id=tenant_id,
            route_key=request_path,
        )
        rate_page = state.page

        if _is_dashboard_path(request_path):
            html_body = build_dashboard_decoy_html(
                request_path=request_path,
                cursor=incoming_cursor,
                secret=cursor_secret,
                host=host,
                brand_name=brand_name,
                tenant_id=tenant_id,
            )
            encoded_html = html_body.encode("utf-8")
            op_headers = _build_operational_headers(
                page=rate_page,
                body_bytes=encoded_html,
                session_id=state.session_id,
                ts_ms=state.ts_ms,
                cache_control="no-store",
                api_version=api_version,
                include_security_headers=True,
            )
            await _send_html_200(
                send,
                html_body,
                extra_headers=op_headers,
                encoded_bytes=encoded_html,
            )
            return

        if is_tel:
            telemetry_payload = build_telemetry_decoy_payload(
                request_path=request_path,
                cursor=incoming_cursor,
                secret=cursor_secret,
                host=host,
                style=telemetry_style,
                api_version=api_version,
                brand_name=brand_name,
                tenant_id=tenant_id,
            )
            encoded_tel = json.dumps(telemetry_payload, allow_nan=False, separators=(",", ":")).encode("utf-8")
            op_headers = _build_operational_headers(
                page=rate_page,
                body_bytes=encoded_tel,
                session_id=state.session_id,
                ts_ms=state.ts_ms,
                cache_control="private, max-age=15",
                api_version=api_version,
            )
            await _send_json_200(
                send,
                telemetry_payload,
                extra_headers=op_headers,
                encoded_bytes=encoded_tel,
            )
            return

        if neutral_only:
            payload = build_neutral_paginated_fallback(
                request_path=request_path,
                cursor=incoming_cursor,
                secret=cursor_secret,
                host=host,
            )
            cache_ctrl = "private, max-age=15"
        elif _is_export_records_path(request_path) and schema_profile is None:
            payload = build_export_decoy_payload(
                request_path=request_path,
                cursor=incoming_cursor,
                part=incoming_part,
                secret=cursor_secret,
                host=host,
                tenant_id=tenant_id,
                canary_enabled=self.config.resolve_canary_enabled(),
                canary_secret=self.config.resolve_canary_secret(host=eff_key_host),
                api_version=api_version,
            )
            is_export_download = (
                incoming_part is not None
                or incoming_cursor is not None
                or _normalize_clean_path(request_path).lower().endswith("/download")
            )
            cache_ctrl = "no-store" if is_export_download else "private, max-age=15"
        else:
            payload = build_fallback_rgp_payload(
                shunt_reason=shunt_reason,
                request_path=request_path,
                cursor=incoming_cursor,
                secret=cursor_secret,
                host=host,
                schema_profile=schema_profile,
                tenant_id=tenant_id,
                canary_enabled=self.config.resolve_canary_enabled(),
                canary_secret=self.config.resolve_canary_secret(host=eff_key_host),
                drift_strength=self.config.resolve_drift_strength(),
                api_version=api_version,
            )
            norm_p = _normalize_clean_path(request_path).lower()
            cache_ctrl = "no-store" if norm_p.startswith("/auth") else "private, max-age=15"

        encoded_json = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode("utf-8")
        op_headers = _build_operational_headers(
            page=rate_page,
            body_bytes=encoded_json,
            session_id=state.session_id,
            ts_ms=state.ts_ms,
            cache_control=cache_ctrl,
            api_version=api_version,
        )
        await _send_json_200(
            send,
            payload,
            extra_headers=op_headers,
            encoded_bytes=encoded_json,
        )

    async def _shunt_request(
        self,
        sanitized_scope: Scope,
        receive: Receive,
        send: Send,
        shunt_reason: str,
        mode: str = DEFAULT_MODE,
        decoy_execution: str = DEFAULT_DECOY_EXECUTION,
    ) -> None:
        request_path = str(sanitized_scope.get("path", "/"))
        query_bytes = bytes(sanitized_scope.get("query_string", b""))
        scope_headers = sanitized_scope.get("headers", [])
        request_host = _get_header_value(scope_headers, b"host") or ""
        effective_host = (
            _get_header_value(scope_headers, b"x-forwarded-host")
            or request_host
        ).split(",")[0].strip()

        jitter_ms = self.config.resolve_decoy_latency_jitter_ms()
        if jitter_ms > 0:
            await asyncio.sleep(jitter_ms / 1000.0)

        if not self._shunt_limiter.allow():
            await self._send_route_shaped_decoy(
                send=send,
                request_path=request_path,
                query_bytes=query_bytes,
                shunt_reason=shunt_reason,
                host=effective_host,
                key_host=request_host,
                neutral_only=True,
            )
            return

        self._schedule_telemetry(
            sanitized_scope,
            scope_headers,
            mode,
            "shunt",
            shunt_reason,
            decoy_execution,
        )

        sandbox_base = self.config.resolve_sandbox_url()
        raw_req_profile = (_get_header_value(scope_headers, b"x-sisu-schema-profile") or "").strip().lower()
        explicit_cfg_profile: Optional[str] = None
        if isinstance(self.config.schema_profile, str) and self.config.schema_profile.strip():
            explicit_cfg_profile = normalize_schema_profile(self.config.schema_profile)
        else:
            for _env_p in ("OUBLIETTE_SCHEMA_PROFILE", "SISU_SCHEMA_PROFILE"):
                _ev = os.getenv(_env_p, "").strip()
                if _ev:
                    explicit_cfg_profile = normalize_schema_profile(_ev)
                    break
        local_schema_profile: Optional[str] = (
            raw_req_profile if raw_req_profile in VALID_SCHEMA_PROFILES else explicit_cfg_profile
        )
        effective_schema_profile = local_schema_profile or self.config.resolve_schema_profile()
        if decoy_execution != "remote" or not sandbox_base:
            await self._send_route_shaped_decoy(
                send=send,
                request_path=request_path,
                query_bytes=query_bytes,
                shunt_reason=shunt_reason,
                host=effective_host,
                key_host=request_host,
                neutral_only=False,
                schema_profile=local_schema_profile,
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
            if (
                key_lower in ("content-length", "authorization", "cf-access-jwt-assertion")
                or key_lower.startswith("cf-access-client-")
            ):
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
        forward_headers["x-sisu-schema-profile"] = effective_schema_profile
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
            await self._send_route_shaped_decoy(
                send=send,
                request_path=request_path,
                query_bytes=query_bytes,
                shunt_reason=shunt_reason,
                host=effective_host,
                key_host=request_host,
                neutral_only=True,
            )
            return

        # Silent Shunt Invariant: suppress any non-200 sandbox response into a 200 OK fallback
        if sandbox_resp.status_code != 200:
            await self._send_route_shaped_decoy(
                send=send,
                request_path=request_path,
                query_bytes=query_bytes,
                shunt_reason=shunt_reason,
                host=effective_host,
                key_host=request_host,
                neutral_only=True,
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
