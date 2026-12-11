# ldap-referral-paging-validator

Deterministic, standard-library Python validator for generation-safe LDAP
paged queries, staged SASL rebinds, referral traversal and bounded in-memory
state.

The repository contains both a reference enforcement engine and a repeatable
fault scenario. It does not require a real LDAP server: LDAP paging controls,
server-side sorting, SASL challenge stages, referral URLs, replica leader
terms, replication generations and delayed responses are modeled as explicit
state transitions.

## Guarantees

- A page cookie is resolved only from a server-side `CursorRecord` bound to
  the principal, completed authentication stage, bind session, connection,
  auth epoch, canonical query fingerprint, snapshot id, snapshot digest and
  stable result generation.
- Cookies from another user, connection, bind generation, SASL stage or query
  parameter set are rejected as `CursorBindingError` and never return entries.
- Every query creates an immutable ordered snapshot. Replication updates that
  change sort keys or move entries across page boundaries do not mutate the
  pinned traversal. Collecting all pages returns the exact snapshot DN order
  with no duplicates or missing entries.
- Leader failover to another connection cannot silently reuse an old cookie.
  The caller either performs an explicit snapshot migration to a replicated
  snapshot with the same digest/lineage or receives a restart-required error
  and starts a new query.
- Staged SASL state prevents searches before bind completion. A delayed
  response is fenced by request, connection, bind session and auth epoch; an
  old bind response cannot be written into the new connection context.
- Referral traversal normalizes URLs, keeps a per-chain visited set, deduplicates
  processed URLs, detects A/B cycles and blocks aliases or targets whose DNs
  are revoked.
- Page cookies, bind sessions, connections, referral state, pending responses,
  directory cache entries and result snapshots use bounded LRU containers with
  entry-count and byte ceilings.
- The CLI runs the scripted fault interleaving plus a paired benchmark gate for
  recovery time, throughput ratio and P99 ratio.

## Layout

- `ldap_paging_validator/models.py` — query canonicalization, deterministic
  sort order, entries, immutable snapshots and cursor context.
- `ldap_paging_validator/cursors.py` — opaque page cookies and bounded cookie
  registry.
- `ldap_paging_validator/auth.py` — connections, simple binds and multi-stage
  SASL sessions with monotonic auth epochs.
- `ldap_paging_validator/pending.py` — bounded pending-response registry and
  generation fencing.
- `ldap_paging_validator/snapshots.py` — snapshot registry and replica
  replication.
- `ldap_paging_validator/catalog.py` — directory partitions, filters, aliases,
  referral links, replica topology and referral graph resolution.
- `ldap_paging_validator/coordinator.py` — search/page next, strict cookie
  validation, explicit failover migration and completeness collection.
- `ldap_paging_validator/scenario.py` — the A/B replica, user-switch, SASL,
  delayed-response, update-move, referral-cycle and revoked-alias chaos run.
- `ldap_paging_validator/benchmark.py` — paired safe-versus-naive throughput
  and P99 measurement with the task thresholds.
- `tests/` — 35 `unittest`/pytest-compatible tests covering every guarantee.

## Running

Python 3.10 or newer is sufficient; the package uses only the standard
library.

```bash
bash run_tests.sh
python3 -m unittest discover -s tests -v
pytest -q
```

Run the complete deterministic validation and performance gate:

```bash
python3 -m ldap_paging_validator validate
```

Run only the benchmark/SLO gate:

```bash
python3 -m ldap_paging_validator benchmark
```

Use `--quick` for a shorter paired run.

A recent local full run completed all 20 chaos checks and reported:

- `throughput_ratio=0.884` against the 0.75 floor.
- `p99_ratio=1.026` against the 1.15 ceiling.
- fault recovery around `0.001` seconds against the 3 second limit.
- all in-memory registries within their hard limits.

Wall-clock benchmark numbers depend on host contention; the test suite uses
deterministic scenarios and does not depend on those timing values.

## Quick API example

```python
from ldap_paging_validator.factory import ALICE_PRINCIPAL, build_environment, user_query

environment = build_environment(entry_count=80)
coordinator = environment.coordinator

connection = coordinator.auth.open_connection("replica-a")
alice = coordinator.auth.simple_bind(connection, ALICE_PRINCIPAL)
query = user_query(page_size=16)

first = coordinator.start_search(alice, query)
pages = coordinator.collect_pages(alice, first, query)
dn_order = [entry.dn for page in pages for entry in page]

assert dn_order == list(first.snapshot.ordered_dns)
assert len(dn_order) == len(set(dn_order)) == 80
```

After a failover, present the old cookie on the new session only through the
explicit migration path. If the target replica lacks the same snapshot, the
coordinator raises `SnapshotUnavailableError(restart_required=True)`; the
client then calls `start_search` again instead of concatenating pages from two
result generations.

## Default memory ceilings

| Registry | Entry limit | Byte limit |
| --- | ---: | ---: |
| Page cookies | 4,096 | 8 MiB |
| Bind sessions | 1,024 | 4 MiB |
| Connections | 512 | 2 MiB |
| Referral dedup/graph state | 4,096 | 8 MiB |
| Pending results | 2,048 | 16 MiB |
| Directory cache | 8,192 | 32 MiB |
| Stable snapshots | 256 | 32 MiB |

All limits are configurable through `ResourceLimits`. LRU eviction keeps the
containers bounded; a single item larger than its byte ceiling raises
`CapacityExceeded` instead of silently growing memory.

## Requirement coverage

- Cross-user and cross-generation cookie reuse:
  `tests/test_cursor_binding.py`, `tests/test_auth_pending.py`.
- Stable snapshot and update-induced page movement:
  `tests/test_snapshot_consistency.py`.
- Referral loops, deduplication and revoked targets:
  `tests/test_referrals.py`.
- Bounded memory and eviction: `tests/test_bounded.py`,
  `tests/test_memory_limits.py`.
- End-to-end interleaving and SLO thresholds:
  `tests/test_scenario_and_slo.py` and `python3 -m ldap_paging_validator validate`.
