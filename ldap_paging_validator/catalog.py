"""In-memory LDAP catalog, replica topology and referral graph resolver."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

from .bounded import BoundedLRUCache, deep_size
from .errors import ReferralDepthError, ReferralLoopError, RevokedTargetError
from .ldapdn import normalize_dn
from .ldapfilter import entry_matches, parse_filter
from .models import Entry, QuerySpec, ReplicaRole, ResourceLimits


@dataclass
class DirectoryPartition:
    base_dn: str
    entry_dns: set[str] = field(default_factory=set)


@dataclass
class AliasRecord:
    alias_dn: str
    target_dn: str
    revoked: bool = False


@dataclass
class ReferralLink:
    request_dn: str
    url: str
    source_dn: str
    created_generation: int


@dataclass
class ReferralHop:
    url: str
    host: str
    port: int
    dn: str
    replica_id: str | None
    decision: str
    detail: str = ""
    next_url: str | None = None


@dataclass
class ReferralTrace:
    start_url: str
    hops: list[ReferralHop]
    status: str
    cycle: tuple[str, ...] = ()
    deduplicated: bool = False
    terminal_replica_id: str | None = None
    terminal_dn: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == "completed"

    def chain_urls(self) -> list[str]:
        return [hop.url for hop in self.hops]


class Catalog:
    """One directory replica's entries, aliases, referrals and cache."""

    def __init__(
        self,
        replica_id: str,
        endpoint: str,
        *,
        role: ReplicaRole = ReplicaRole.FOLLOWER,
        limits: ResourceLimits | None = None,
        clock=time.monotonic,
    ) -> None:
        self.replica_id = replica_id
        self.endpoint = endpoint.rstrip("/")
        self.role = role
        self.leader_term = 1 if role is ReplicaRole.LEADER else 0
        self.generation = 1
        self.clock = clock
        self.limits = limits or ResourceLimits()
        self.entries: dict[str, Entry] = {}
        self.partitions: dict[str, DirectoryPartition] = {}
        self.aliases: dict[str, AliasRecord] = {}
        self.referral_links: list[ReferralLink] = []
        self.revoked_dns: set[str] = set()
        self.cache = BoundedLRUCache[
            tuple[str, str], Entry
        ](
            self.limits.cache_max_entries,
            self.limits.cache_max_bytes,
            name=f"directory-cache-{replica_id}",
            weight_fn=lambda _key, entry: deep_size(entry),
        )

    def add_partition(self, base_dn: str) -> DirectoryPartition:
        normalized = normalize_dn(base_dn)
        partition = self.partitions.get(normalized)
        if partition is None:
            partition = DirectoryPartition(base_dn=normalized)
            self.partitions[normalized] = partition
        return partition

    def add_entry(self, entry: Entry, *, partition_base: str | None = None) -> None:
        key = normalize_dn(entry.dn)
        self.entries[key] = entry
        self.cache.put((self.replica_id, key), entry.copy())
        if partition_base:
            partition = self.add_partition(partition_base)
            partition.entry_dns.add(key)

    def update_entry(
        self,
        dn: str,
        *,
        attributes: dict[str, list[str]] | None = None,
        version: int | None = None,
        revoked: bool | None = None,
    ) -> Entry:
        key = normalize_dn(dn)
        entry = self.entries.get(key)
        if entry is None:
            raise KeyError(f"entry {dn} does not exist on {self.replica_id}")
        if attributes:
            for name, values in attributes.items():
                entry.attributes[name.lower()] = list(values)
        entry.version = entry.version + 1 if version is None else version
        if revoked is not None:
            entry.revoked = revoked
            if revoked:
                self.revoked_dns.add(key)
        self.generation += 1
        self.cache.pop((self.replica_id, key))
        self.cache.put((self.replica_id, key), entry.copy())
        return entry

    def mark_revoked_dn(self, dn: str) -> None:
        key = normalize_dn(dn)
        self.revoked_dns.add(key)
        entry = self.entries.get(key)
        if entry is not None:
            entry.revoked = True
            self.cache.put((self.replica_id, key), entry.copy())

    def add_alias(self, alias_dn: str, target_dn: str, *, revoked: bool = False) -> AliasRecord:
        record = AliasRecord(
            alias_dn=normalize_dn(alias_dn),
            target_dn=normalize_dn(target_dn),
            revoked=revoked,
        )
        self.aliases[record.alias_dn] = record
        if revoked:
            self.revoked_dns.add(record.alias_dn)
        return record

    def add_referral(self, request_dn: str, url: str, *, source_dn: str = "cn=referral-object") -> ReferralLink:
        link = ReferralLink(
            request_dn=normalize_dn(request_dn),
            url=url,
            source_dn=source_dn,
            created_generation=self.generation,
        )
        self.referral_links.append(link)
        return link

    def get_entry(self, dn: str, *, use_cache: bool = True) -> Entry | None:
        key = normalize_dn(dn)
        if use_cache:
            cached = self.cache.get((self.replica_id, key))
            if cached is not None:
                return cached.copy()
        entry = self.entries.get(key)
        if entry is None:
            return None
        self.cache.put((self.replica_id, key), entry.copy())
        return entry.copy()

    def query(self, query: QuerySpec) -> list[Entry]:
        node = parse_filter(query.filter_text)
        base = normalize_dn(query.base_dn)
        matches: list[Entry] = []
        for key, entry in self.entries.items():
            if base and key != base and not key.endswith("," + base):
                continue
            if entry_matches(entry, node):
                matches.append(entry.copy())
        return matches

    def resolve_alias(self, dn: str, depth: int = 0) -> str:
        key = normalize_dn(dn)
        if depth > 8:
            raise ReferralDepthError("alias chain exceeds eight hops")
        alias = self.aliases.get(key)
        if alias is None:
            return key
        if alias.revoked or alias.target_dn in self.revoked_dns:
            raise RevokedTargetError(
                f"alias {alias.alias_dn} points to revoked DN {alias.target_dn}",
                details={"alias": alias.alias_dn, "target": alias.target_dn},
            )
        if alias.target_dn == key:
            raise ReferralLoopError(
                f"alias {key} points to itself",
                cycle=(key, key),
            )
        return self.resolve_alias(alias.target_dn, depth + 1)

    def referral_for_dn(self, dn: str) -> str | None:
        key = normalize_dn(dn)
        for link in self.referral_links:
            if link.request_dn == key:
                return link.url
        return None

    def cache_stats(self):
        return self.cache.stats().__dict__


class Cluster:
    def __init__(self, limits: ResourceLimits | None = None) -> None:
        self.limits = limits or ResourceLimits()
        self.replicas: dict[str, Catalog] = {}
        self.current_leader_id: str | None = None

    def add_replica(self, catalog: Catalog) -> Catalog:
        self.replicas[catalog.replica_id] = catalog
        if catalog.role is ReplicaRole.LEADER and self.current_leader_id is None:
            self.current_leader_id = catalog.replica_id
        return catalog

    def get(self, replica_id: str) -> Catalog:
        try:
            return self.replicas[replica_id]
        except KeyError as exc:
            raise KeyError(f"unknown replica {replica_id}") from exc

    def by_endpoint(self, host: str, port: int) -> Catalog | None:
        for catalog in self.replicas.values():
            parsed = urlsplit(catalog.endpoint)
            catalog_host = (parsed.hostname or "").lower()
            catalog_port = parsed.port or (389 if parsed.scheme == "ldap" else 636)
            if catalog_host == host.lower() and catalog_port == port:
                return catalog
        return None

    def promote(self, replica_id: str, *, term: int | None = None) -> Catalog:
        new_leader = self.get(replica_id)
        for catalog in self.replicas.values():
            if catalog.replica_id == replica_id:
                catalog.role = ReplicaRole.LEADER
                catalog.leader_term = (
                    term if term is not None else catalog.leader_term + 1
                )
            else:
                catalog.role = ReplicaRole.FOLLOWER
                if catalog.role is ReplicaRole.FOLLOWER:
                    pass
        self.current_leader_id = replica_id
        return new_leader

    def failover(self, replica_id: str, *, term: int | None = None) -> Catalog:
        return self.promote(replica_id, term=term)

    def leader(self) -> Catalog:
        if self.current_leader_id is None:
            raise RuntimeError("cluster has no leader")
        return self.get(self.current_leader_id)


class ReferralResolver:
    def __init__(self, cluster: Cluster, limits: ResourceLimits | None = None) -> None:
        self.cluster = cluster
        self.limits = limits or ResourceLimits()
        self.processed = BoundedLRUCache[
            str, ReferralTrace
        ](
            self.limits.referral_max_entries,
            self.limits.referral_max_bytes,
            name="referral-dedup",
            weight_fn=lambda _key, trace: deep_size(trace),
        )
        self.loop_detections = 0
        self.revoked_blocks = 0
        self.deduplicated = 0

    @staticmethod
    def normalize_url(url: str) -> str:
        parsed = urlsplit(url)
        scheme = (parsed.scheme or "ldap").lower()
        host = (parsed.hostname or "").lower()
        default_port = 636 if scheme == "ldaps" else 389
        port = parsed.port or default_port
        dn = normalize_dn(unquote(parsed.path.lstrip("/")))
        return f"{scheme}://{host}:{port}/{dn}"

    @staticmethod
    def parse_url(url: str) -> tuple[str, int, str]:
        normalized = ReferralResolver.normalize_url(url)
        parsed = urlsplit(normalized)
        port = parsed.port or 389
        dn = normalize_dn(unquote(parsed.path.lstrip("/")))
        return (parsed.hostname or "", port, dn)

    def follow(
        self,
        start_url: str,
        *,
        max_hops: int | None = None,
        use_cache: bool = True,
    ) -> ReferralTrace:
        max_hops = self.limits and max_hops if max_hops is None else max_hops
        if max_hops is None:
            max_hops = self.limits and 4
        start = self.normalize_url(start_url)
        if use_cache:
            cached = self.processed.get(start)
            if cached is not None:
                self.deduplicated += 1
                cached.deduplicated = True
                return cached

        chain: list[str] = []
        active: set[str] = set()
        hops: list[ReferralHop] = []
        current = start

        for _step in range(max_hops + 1):
            if current in active:
                cycle_start = chain.index(current)
                cycle = tuple(chain[cycle_start:] + [current])
                host, port, dn = self.parse_url(current)
                hop = ReferralHop(
                    url=current,
                    host=host,
                    port=port,
                    dn=dn,
                    replica_id=None,
                    decision="loop",
                    detail="referral URL already present in this chain",
                )
                hops.append(hop)
                trace = ReferralTrace(
                    start_url=start,
                    hops=hops,
                    status="loop_detected",
                    cycle=cycle,
                )
                self.loop_detections += 1
                self.processed.put(start, trace)
                return trace

            chain.append(current)
            active.add(current)
            host, port, dn = self.parse_url(current)
            catalog = self.cluster.by_endpoint(host, port)
            replica_id = catalog.replica_id if catalog else None

            if catalog is None:
                hop = ReferralHop(
                    url=current, host=host, port=port, dn=dn,
                    replica_id=None, decision="unknown_target",
                    detail="no registered replica endpoint",
                )
                hops.append(hop)
                trace = ReferralTrace(start, hops, "unknown_target")
                self.processed.put(start, trace)
                return trace

            try:
                resolved_dn = catalog.resolve_alias(dn)
                if resolved_dn in catalog.revoked_dns:
                    raise RevokedTargetError(
                        f"target DN {resolved_dn} is revoked on {catalog.replica_id}"
                    )
            except RevokedTargetError as exc:
                self.revoked_blocks += 1
                hop = ReferralHop(
                    url=current, host=host, port=port, dn=dn,
                    replica_id=replica_id, decision="revoked",
                    detail=exc.message,
                )
                hops.append(hop)
                trace = ReferralTrace(start, hops, "revoked_target")
                self.processed.put(start, trace)
                return trace

            next_url = catalog.referral_for_dn(resolved_dn)
            if not next_url:
                hop = ReferralHop(
                    url=current, host=host, port=port, dn=resolved_dn,
                    replica_id=replica_id, decision="terminal",
                    detail="target replica has no further referral",
                )
                hops.append(hop)
                trace = ReferralTrace(
                    start_url=start,
                    hops=hops,
                    status="completed",
                    terminal_replica_id=replica_id,
                    terminal_dn=resolved_dn,
                )
                self.processed.put(start, trace)
                return trace

            normalized_next = self.normalize_url(next_url)
            hop = ReferralHop(
                url=current, host=host, port=port, dn=resolved_dn,
                replica_id=replica_id, decision="followed",
                next_url=normalized_next,
            )
            hops.append(hop)
            current = normalized_next

        trace = ReferralTrace(
            start_url=start,
            hops=hops,
            status="depth_exceeded",
        )
        self.processed.put(start, trace)
        raise ReferralDepthError(
            f"referral chain exceeded {max_hops} hops",
            details={"start": start, "chain": chain},
        )

    def follow_strict(self, start_url: str, **kwargs) -> ReferralTrace:
        trace = self.follow(start_url, **kwargs)
        if trace.status == "loop_detected":
            raise ReferralLoopError(
                "referral cycle detected: " + " -> ".join(trace.cycle),
                cycle=trace.cycle,
            )
        if trace.status == "revoked_target":
            raise RevokedTargetError(
                trace.hops[-1].detail or "referral target is revoked",
                details={"url": trace.hops[-1].url},
            )
        if trace.status in ("unknown_target", "depth_exceeded"):
            raise ReferralError(trace.status)
        return trace

    def stats(self):
        return {
            "dedup_cache": self.processed.stats().__dict__,
            "loop_detections": self.loop_detections,
            "revoked_blocks": self.revoked_blocks,
            "deduplicated": self.deduplicated,
        }
