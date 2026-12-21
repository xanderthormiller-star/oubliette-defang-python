# Copyright (c) 2026 SiSu (MIT License)
"""Cryptographic provenance canary generation, verification, and CLI for Oubliette."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
from typing import Any, Dict, List, Optional, Sequence

CANARY_FALSE_POSITIVE_BOUND: float = 2.0 ** -48
CANARY_FALSE_POSITIVE_BOUND_STR: str = "2^-48"

_CANARY_TOKEN_RE = re.compile(r"\b(acct|trc|ref|ext)_([0-9a-f]{4,16})_([0-9a-f]{12})\b")
_DEFAULT_CANARY_SECRET: str = secrets.token_hex(32)


def _resolve_canary_secret(secret: Optional[str] = None) -> bytes:
    raw = (
        secret
        or os.getenv("SISU_CANARY_SECRET")
        or os.getenv("SISU_CURSOR_SECRET")
        or _DEFAULT_CANARY_SECRET
    )
    return raw.encode("utf-8")


def generate_canary_id(
    secret: Optional[str],
    tenant_id: str,
    kind: str,
    index: int,
) -> str:
    """Generate a format-valid per-tenant HMAC-SHA256 provenance canary ID.

    Format: ``<kind>_<index_hex>_<mac12>`` (48-bit MAC tag -> 2^-48 false-positive bound).
    """
    norm_kind = kind if kind in ("acct", "trc", "ref", "ext") else "trc"
    norm_tenant = (tenant_id or "default").strip() or "default"
    idx_val = max(0, int(index))
    index_hex = f"{idx_val:04x}"
    key = _resolve_canary_secret(secret)
    msg = f"sisu-canary:v1:{norm_tenant}:{norm_kind}:{index_hex}".encode("utf-8")
    mac12 = hmac.new(key, msg, hashlib.sha256).hexdigest()[:12]
    return f"{norm_kind}_{index_hex}_{mac12}"


def verify_canary(
    secret: Optional[str],
    tenant_id: str,
    text: str,
) -> Dict[str, Any]:
    """Scan text for per-tenant HMAC-SHA256 provenance canaries."""
    norm_tenant = (tenant_id or "default").strip() or "default"
    key = _resolve_canary_secret(secret)
    matched: List[str] = []
    seen: set[str] = set()

    for match in _CANARY_TOKEN_RE.finditer(text or ""):
        kind, index_hex, candidate_mac = match.group(1), match.group(2), match.group(3)
        msg = f"sisu-canary:v1:{norm_tenant}:{kind}:{index_hex}".encode("utf-8")
        expected_mac = hmac.new(key, msg, hashlib.sha256).hexdigest()[:12]
        if hmac.compare_digest(candidate_mac, expected_mac):
            token = f"{kind}_{index_hex}_{candidate_mac}"
            if token not in seen:
                seen.add(token)
                matched.append(token)

    return {
        "matched": bool(matched),
        "matched_canaries": matched,
        "match_count": len(matched),
        "tenant_id": norm_tenant,
        "false_positive_bound": CANARY_FALSE_POSITIVE_BOUND,
        "false_positive_bound_str": CANARY_FALSE_POSITIVE_BOUND_STR,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint for ``oubliette-verify-canary``."""
    parser = argparse.ArgumentParser(
        prog="oubliette-verify-canary",
        description="Verify SiSu Oubliette provenance canaries in text or files.",
    )
    parser.add_argument(
        "--tenant-id",
        required=True,
        help="Tenant identifier used when generating provenance canaries.",
    )
    parser.add_argument(
        "--secret",
        default=None,
        help="Canary HMAC secret (defaults to SISU_CANARY_SECRET or SISU_CURSOR_SECRET).",
    )
    parser.add_argument(
        "--text",
        default=None,
        help="Inline text to inspect for provenance canaries.",
    )
    parser.add_argument(
        "--file",
        default=None,
        help="Path to a text/JSON/corpus file to inspect (reads stdin if omitted).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.text is not None:
        corpus = args.text
    elif args.file is not None:
        with open(args.file, "r", encoding="utf-8", errors="replace") as fh:
            corpus = fh.read()
    else:
        corpus = sys.stdin.read()

    result = verify_canary(args.secret, args.tenant_id, corpus)
    print(json.dumps(result, indent=2))
    return 0 if result["matched"] else 1


__all__ = [
    "CANARY_FALSE_POSITIVE_BOUND",
    "CANARY_FALSE_POSITIVE_BOUND_STR",
    "generate_canary_id",
    "main",
    "verify_canary",
]
