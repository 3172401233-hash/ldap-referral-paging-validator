"""Deterministic LDAP paging, SASL bind and referral consistency validator.

The package is a stdlib-only reference model plus executable checks.  It models
the failure interleavings in the task statement and enforces generation-bound
page cursors, bounded in-memory state, referral loop/revocation guards and SLO
measurements.
"""

from .bounded import BoundedLRUCache, CacheStats, CapacityExceeded, deep_size
from .catalog import Catalog, Cluster, DirectoryPartition, ReferralResolver
from .coordinator import PagingCoordinator, PageOutcome
from .cursors import CookieStore, CursorRecord
from .errors import (
    AuthStateError,
    CursorBindingError,
    CursorError,
    CursorExpiredError,
    LdapValidationError,
    ReferralLoopError,
    ReferralError,
    RevokedTargetError,
    SnapshotUnavailableError,
    StaleResponseError,
)
from .factory import LdapEnvironment, build_environment
from .models import (
    AuthStage,
    BindSession,
    Connection,
    Entry,
    PageResult,
    QuerySpec,
    SortKey,
    CursorContext,
    Snapshot,
)
from .pending import PendingRegistry, PendingResponse
from .scenario import ChaosReport, run_chaos_validation
from .snapshots import SnapshotRegistry

__version__ = "1.0.0"

__all__ = [
    "AuthStage",
    "AuthStateError",
    "BoundedLRUCache",
    "BindSession",
    "CacheStats",
    "CapacityExceeded",
    "Catalog",
    "ChaosReport",
    "Cluster",
    "Connection",
    "CookieStore",
    "CursorBindingError",
    "CursorContext",
    "CursorError",
    "CursorExpiredError",
    "CursorRecord",
    "DirectoryPartition",
    "Entry",
    "LdapEnvironment",
    "LdapValidationError",
    "PageOutcome",
    "PageResult",
    "PagingCoordinator",
    "PendingRegistry",
    "PendingResponse",
    "QuerySpec",
    "ReferralLoopError",
    "ReferralResolver",
    "ReferralError",
    "RevokedTargetError",
    "Snapshot",
    "SnapshotRegistry",
    "SnapshotUnavailableError",
    "SortKey",
    "StaleResponseError",
    "build_environment",
    "deep_size",
    "run_chaos_validation",
]
