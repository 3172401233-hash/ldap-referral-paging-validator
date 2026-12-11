"""Deterministic wiring for the LDAP replica and referral fixture."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

from .catalog import Catalog, Cluster
from .coordinator import PagingCoordinator
from .models import Entry, QuerySpec, ReplicaRole, ResourceLimits, SortKey

USERS_BASE = "ou=users,dc=example,dc=org"
OTHER_BASE = "ou=other,dc=example,dc=org"
PARTNERS_BASE = "ou=partners,dc=example,dc=org"
ALIASES_BASE = "ou=aliases,dc=example,dc=org"
REVOKED_BASE = "ou=revoked,dc=example,dc=org"
IDENTITIES_BASE = "ou=identities,dc=example,dc=org"

ALICE_PRINCIPAL = f"uid=alice,{IDENTITIES_BASE}"
BOB_PRINCIPAL = f"uid=bob,{IDENTITIES_BASE}"


class ManualClock:
    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


@dataclass
class LdapEnvironment:
    coordinator: PagingCoordinator
    cluster: Cluster
    limits: ResourceLimits
    clock: Callable[[], float]
    catalog_a: Catalog
    catalog_b: Catalog


def user_query(page_size: int = 16, *, base_dn: str = USERS_BASE) -> QuerySpec:
    return QuerySpec(
        base_dn=base_dn,
        filter_text="(objectClass=person)",
        attributes=("cn", "uid", "mail"),
        page_size=page_size,
        sort_keys=(SortKey("cn"), SortKey("uid")),
    )


def simple_entry(dn: str, cn: str, *, uid: str | None = None, version: int = 1) -> Entry:
    return Entry(
        dn=dn,
        attributes={
            "objectClass": ["top", "person", "organizationalPerson"],
            "cn": [cn],
            "uid": [uid or cn],
            "mail": [f"{cn.replace(' ', '.').lower()}@example.org"],
        },
        version=version,
    )


def build_environment(
    limits: ResourceLimits | None = None,
    *,
    entry_count: int = 80,
    clock: Callable[[], float] | None = None,
    cookie_secret: bytes | None = None,
) -> LdapEnvironment:
    limits = limits or ResourceLimits()
    clock = clock or time.monotonic
    cluster = Cluster(limits)
    catalog_a = Catalog(
        "replica-a",
        "ldap://a.example:389",
        role=ReplicaRole.LEADER,
        limits=limits,
        clock=clock,
    )
    catalog_b = Catalog(
        "replica-b",
        "ldap://b.example:389",
        role=ReplicaRole.FOLLOWER,
        limits=limits,
        clock=clock,
    )
    cluster.add_replica(catalog_a)
    cluster.add_replica(catalog_b)

    for base in (USERS_BASE, OTHER_BASE, PARTNERS_BASE, ALIASES_BASE, REVOKED_BASE, IDENTITIES_BASE):
        catalog_a.add_partition(base)
        catalog_b.add_partition(base)

    for index in range(entry_count):
        name = f"user-{index:04d}"
        dn = f"cn={name},{USERS_BASE}"
        entry = simple_entry(dn, name, uid=f"uid-{index:04d}")
        catalog_a.add_entry(entry, partition_base=USERS_BASE)
        catalog_b.add_entry(entry.copy(), partition_base=USERS_BASE)

    for index in range(12):
        name = f"other-{index:02d}"
        dn = f"cn={name},{OTHER_BASE}"
        entry = simple_entry(dn, name, uid=f"other-uid-{index:02d}")
        catalog_a.add_entry(entry, partition_base=OTHER_BASE)
        catalog_b.add_entry(entry.copy(), partition_base=OTHER_BASE)

    for index in range(6):
        name = f"partner-{index:02d}"
        dn = f"cn={name},{PARTNERS_BASE}"
        catalog_b.add_entry(simple_entry(dn, name, uid=f"partner-uid-{index:02d}"), partition_base=PARTNERS_BASE)

    revoked_dn = f"cn=revoked-user,{REVOKED_BASE}"
    revoked_entry = simple_entry(revoked_dn, "revoked-user", uid="revoked-uid")
    revoked_entry.revoked = True
    catalog_a.add_entry(revoked_entry, partition_base=REVOKED_BASE)
    catalog_a.mark_revoked_dn(revoked_dn)
    catalog_b.add_entry(revoked_entry.copy(), partition_base=REVOKED_BASE)
    catalog_b.mark_revoked_dn(revoked_dn)

    catalog_a.add_alias(
        f"cn=old-alias,{ALIASES_BASE}",
        revoked_dn,
    )

    catalog_a.add_referral(
        "dc=example,dc=org",
        "ldap://b.example:389/dc=example,dc=org",
        source_dn=f"cn=referral-a,dc=example,dc=org",
    )
    catalog_b.add_referral(
        "dc=example,dc=org",
        "ldap://a.example:389/dc=example,dc=org",
        source_dn=f"cn=referral-b,dc=example,dc=org",
    )
    catalog_a.add_referral(
        PARTNERS_BASE,
        f"ldap://b.example:389/{PARTNERS_BASE}",
        source_dn=f"cn=partner-referral-a,{ALIASES_BASE}",
    )

    for principal in (ALICE_PRINCIPAL, BOB_PRINCIPAL):
        uid = principal.split("=", 1)[1].split(",", 1)[0]
        identity = simple_entry(principal, uid, uid=uid)
        catalog_a.add_entry(identity, partition_base=IDENTITIES_BASE)
        catalog_b.add_entry(identity.copy(), partition_base=IDENTITIES_BASE)

    coordinator = PagingCoordinator(
        cluster,
        limits,
        clock=clock,
        cookie_secret=cookie_secret or b"ldap-paging-validator-fixed-secret",
    )
    return LdapEnvironment(
        coordinator=coordinator,
        cluster=cluster,
        limits=limits,
        clock=clock,
        catalog_a=catalog_a,
        catalog_b=catalog_b,
    )
