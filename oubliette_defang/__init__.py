# Copyright (c) 2026 SiSu (MIT License)
from __future__ import annotations

from .middleware import (
    DEFAULT_DECOY_EXECUTION,
    DEFAULT_DECOY_ROUTE_PATHS,
    DEFAULT_EDGE_MAX_SHUNT_RPS,
    DEFAULT_LURE_PATHS,
    DEFAULT_MODE,
    DEFAULT_PASS_THROUGH_PATHS,
    DEFAULT_PROTECTED_PATH_PREFIXES,
    DEFAULT_SANDBOX_URL,
    SDK_VERSION,
    OublietteConfig,
    OublietteDefangMiddleware,
    build_dashboard_decoy_html,
    build_fallback_rgp_payload,
    build_neutral_paginated_fallback,
    build_polymorphic_decoy_payload,
    build_telemetry_decoy_payload,
    constant_time_secret_equals,
    generate_opaque_cursor,
    hash_client_ip,
    reset_deduplicated_warnings,
    scrub_telemetry_event,
)

__version__ = SDK_VERSION

__all__ = [
    "DEFAULT_DECOY_EXECUTION",
    "DEFAULT_DECOY_ROUTE_PATHS",
    "DEFAULT_EDGE_MAX_SHUNT_RPS",
    "DEFAULT_LURE_PATHS",
    "DEFAULT_MODE",
    "DEFAULT_PASS_THROUGH_PATHS",
    "DEFAULT_PROTECTED_PATH_PREFIXES",
    "DEFAULT_SANDBOX_URL",
    "SDK_VERSION",
    "__version__",
    "OublietteConfig",
    "OublietteDefangMiddleware",
    "build_dashboard_decoy_html",
    "build_fallback_rgp_payload",
    "build_neutral_paginated_fallback",
    "build_polymorphic_decoy_payload",
    "build_telemetry_decoy_payload",
    "constant_time_secret_equals",
    "generate_opaque_cursor",
    "hash_client_ip",
    "reset_deduplicated_warnings",
    "scrub_telemetry_event",
]
