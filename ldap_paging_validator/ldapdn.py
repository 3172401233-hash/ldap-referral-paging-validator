"""Small DN and canonicalization helpers used by cursor fingerprints."""

from __future__ import annotations

import hashlib
import json
from typing import Any
from functools import lru_cache


def split_rdns(dn: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    escaped = False
    quoted = False
    for char in dn:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\" :
            current.append(char)
            escaped = True
        elif char == '"':
            quoted = not quoted
            current.append(char)
        elif char == "," and not quoted:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    if current or parts:
        parts.append("".join(current).strip())
    return parts


@lru_cache(maxsize=8192)
def normalize_dn(dn: str) -> str:
    """Normalize attribute type case and surrounding RDN whitespace."""

    normalized_rdns: list[str] = []
    for rdn in split_rdns(dn or ""):
        normalized_attributes: list[str] = []
        for attribute in rdn.split("+"):
            if "=" not in attribute:
                continue
            name, value = attribute.split("=", 1)
            normalized_attributes.append(f"{name.strip().lower()}={value.strip()}")
        if normalized_attributes:
            normalized_rdns.append("+".join(normalized_attributes))
    return ",".join(normalized_rdns)


def dn_equals(left: str, right: str) -> bool:
    return normalize_dn(left) == normalize_dn(right)


def dn_matches_base(dn: str, base_dn: str) -> bool:
    normalized_dn = normalize_dn(dn)
    normalized_base = normalize_dn(base_dn)
    if not normalized_base:
        return True
    return normalized_dn == normalized_base or normalized_dn.endswith(
        "," + normalized_base
    )


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")


def fingerprint(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()
