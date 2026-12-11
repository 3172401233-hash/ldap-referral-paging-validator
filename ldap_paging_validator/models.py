"""Core LDAP domain objects and immutable pagination context."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .bounded import deep_size
from .ldapdn import fingerprint, normalize_dn


class AuthStage(str, Enum):
    ANONYMOUS = "anonymous"
    SASL_IN_PROGRESS = "sasl-in-progress"
    BOUND = "bound"
    UNBOUND = "unbound"


class ReplicaRole(str, Enum):
    LEADER = "leader"
    FOLLOWER = "follower"


@dataclass(frozen=True)
class SortKey:
    attribute: str
    reverse: bool = False

    def canonical(self) -> tuple[str, bool]:
        return (self.attribute.strip().lower(), self.reverse)


@dataclass(frozen=True)
class QuerySpec:
    base_dn: str = "dc=example,dc=org"
    filter_text: str = "(objectClass=person)"
    attributes: tuple[str, ...] = ()
    scope: str = "subtree"
    page_size: int = 24
    sort_keys: tuple[SortKey, ...] = (SortKey("cn"),)
    deref_aliases: str = "never"
    follow_referrals: bool = True
    max_referral_hops: int = 4

    def __post_init__(self) -> None:
        if not 1 <= self.page_size <= 10_000:
            raise ValueError("page_size must be between 1 and 10000")
        if not 0 <= self.max_referral_hops <= 16:
            raise ValueError("max_referral_hops must be between 0 and 16")
        if self.scope not in ("base", "one", "sub", "subtree"):
            raise ValueError("unsupported LDAP search scope")

    def canonical_dict(self) -> dict[str, Any]:
        return {
            "base_dn": normalize_dn(self.base_dn),
            "filter": " ".join(self.filter_text.split()),
            "attributes": tuple(sorted(attr.lower() for attr in self.attributes)),
            "scope": self.scope,
            "page_size": self.page_size,
            "sort_keys": [key.canonical() for key in self.sort_keys],
            "deref_aliases": self.deref_aliases.lower(),
            "follow_referrals": self.follow_referrals,
            "max_referral_hops": self.max_referral_hops,
        }

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.canonical_dict())


@dataclass
class Entry:
    dn: str
    attributes: dict[str, list[str]] = field(default_factory=dict)
    version: int = 1
    revoked: bool = False

    def __post_init__(self) -> None:
        normalized: dict[str, list[str]] = {}
        for name, values in self.attributes.items():
            normalized[name.lower()] = list(values)
        self.attributes = normalized

    def copy(self) -> "Entry":
        clone = object.__new__(Entry)
        clone.dn = self.dn
        clone.attributes = {name: list(values) for name, values in self.attributes.items()}
        clone.version = self.version
        clone.revoked = self.revoked
        return clone

    def value(self, attribute: str, default: str = "") -> str:
        values = self.attributes.get(attribute.lower(), [])
        return values[0] if values else default

    def sort_value(self, key: SortKey) -> str:
        values = self.attributes.get(key.attribute.lower(), [])
        return values[0].lower() if values else ""


def order_entries(entries: list[Entry], query: QuerySpec) -> list[Entry]:
    """Return the total deterministic order used by one snapshot."""

    ordered = sorted(entries, key=lambda entry: normalize_dn(entry.dn))
    for sort_key in reversed(query.sort_keys):
        ordered.sort(
            key=lambda entry, key=sort_key: entry.sort_value(key),
            reverse=sort_key.reverse,
        )
    return ordered


@dataclass(frozen=True)
class CursorContext:
    principal: str
    auth_stage: str
    bind_session_id: str
    connection_id: str
    auth_epoch: int
    query_fingerprint: str
    snapshot_id: str
    snapshot_digest: str
    result_generation: int

    def canonical_dict(self) -> dict[str, Any]:
        return {
            "principal": normalize_dn(self.principal) if "=" in self.principal else self.principal,
            "auth_stage": self.auth_stage,
            "bind_session_id": self.bind_session_id,
            "connection_id": self.connection_id,
            "auth_epoch": self.auth_epoch,
            "query_fingerprint": self.query_fingerprint,
            "snapshot_id": self.snapshot_id,
            "snapshot_digest": self.snapshot_digest,
            "result_generation": self.result_generation,
        }

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.canonical_dict())


@dataclass
class Snapshot:
    snapshot_id: str
    query_fingerprint: str
    result_generation: int
    replica_id: str
    created_at: float
    ordered_dns: tuple[str, ...]
    entries: dict[str, Entry]
    sort_signature: str
    digest: str
    memory_bytes: int = 0

    @classmethod
    def create(
        cls,
        *,
        snapshot_id: str,
        query: QuerySpec,
        entries: list[Entry],
        result_generation: int,
        replica_id: str,
        created_at: float,
    ) -> "Snapshot":
        ordered = order_entries(entries, query)
        frozen_entries = {entry.dn: entry for entry in ordered}
        ordered_dns = tuple(entry.dn for entry in ordered)
        manifest = "\0".join(ordered_dns)
        digest = hashlib.sha256(
            (query.fingerprint + "\0" + str(result_generation) + "\0" + manifest).encode("utf-8")
        ).hexdigest()
        sort_signature = hashlib.sha256(repr(query.sort_keys).encode("utf-8")).hexdigest()
        snapshot = cls(
            snapshot_id=snapshot_id,
            query_fingerprint=query.fingerprint,
            result_generation=result_generation,
            replica_id=replica_id,
            created_at=created_at,
            ordered_dns=ordered_dns,
            entries=frozen_entries,
            sort_signature=sort_signature,
            digest=digest,
        )
        snapshot.memory_bytes = 8192 + len(ordered) * 2048
        return snapshot

    def page(self, offset: int, page_size: int) -> list[Entry]:
        if offset < 0 or page_size <= 0:
            raise ValueError("invalid page offset or size")
        return [self.entries[dn].copy() for dn in self.ordered_dns[offset : offset + page_size]]

    def memory_size(self) -> int:
        return self.memory_bytes or deep_size(self)

    @property
    def total(self) -> int:
        return len(self.ordered_dns)



@dataclass
class PageResult:
    entries: list[Entry]
    cookie: str | None
    offset: int
    page_size: int
    snapshot_id: str
    result_generation: int
    has_more: bool
    query_fingerprint: str

    def dns(self) -> list[str]:
        return [entry.dn for entry in self.entries]


@dataclass
class BindSession:
    bind_id: str
    connection_id: str
    principal: str
    mechanism: str
    auth_epoch: int
    stage: AuthStage
    created_at: float
    updated_at: float
    sasl_step: int = 0
    challenge: str | None = None
    active: bool = True
    superseded_by: str | None = None
    credential_generation: int = 1

    def memory_size(self) -> int:
        return deep_size(self)


@dataclass
class Connection:
    connection_id: str
    replica_id: str
    endpoint: str
    generation: int
    created_at: float
    state: str = "connected"
    current_bind_id: str | None = None
    pending_bind_id: str | None = None
    bind_epoch: int = 0
    closed: bool = False

    def memory_size(self) -> int:
        return deep_size(self)


@dataclass(frozen=True)
class ResourceLimits:
    cookie_max_entries: int = 4096
    cookie_max_bytes: int = 8 * 1024 * 1024
    bind_max_entries: int = 1024
    bind_max_bytes: int = 4 * 1024 * 1024
    connection_max_entries: int = 512
    connection_max_bytes: int = 2 * 1024 * 1024
    referral_max_entries: int = 4096
    referral_max_bytes: int = 8 * 1024 * 1024
    pending_max_entries: int = 2048
    pending_max_bytes: int = 16 * 1024 * 1024
    cache_max_entries: int = 8192
    cache_max_bytes: int = 32 * 1024 * 1024
    snapshot_max_entries: int = 256
    snapshot_max_bytes: int = 32 * 1024 * 1024
    latency_samples: int = 10_000

    def validate(self) -> None:
        for name, value in vars(self).items():
            if name == "latency_samples":
                if value <= 0:
                    raise ValueError(f"{name} must be positive")
            elif value <= 0:
                raise ValueError(f"{name} must be positive")
