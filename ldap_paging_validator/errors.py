"""Typed failures for the LDAP paging/referral validator."""

from __future__ import annotations

from typing import Any


class LdapValidationError(RuntimeError):
    """Base class for deterministic validator failures."""

    code = "ldap-validation-error"

    def __init__(
        self,
        message: str,
        *,
        restart_required: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.restart_required = restart_required
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "restart_required": self.restart_required,
            "details": self.details,
        }


class CapacityExceeded(LdapValidationError):
    code = "memory-capacity-exceeded"


class AuthStateError(LdapValidationError):
    code = "authentication-state-invalid"


class CursorError(LdapValidationError):
    code = "page-cursor-invalid"


class CursorBindingError(CursorError):
    """A cookie does not belong to the presented bind/query/generation."""

    code = "cursor-binding-mismatch"

    def __init__(self, message: str, *, reason: str, **details: Any) -> None:
        super().__init__(message, restart_required=True, details={"reason": reason, **details})
        self.reason = reason


class CursorExpiredError(CursorError):
    code = "page-cursor-expired"


class CursorUnknownError(CursorError):
    code = "page-cursor-unknown"


class SnapshotUnavailableError(CursorError):
    code = "stable-snapshot-unavailable"

    def __init__(self, message: str, *, reason: str, **details: Any) -> None:
        super().__init__(message, restart_required=True, details={"reason": reason, **details})
        self.reason = reason


class ReferralError(LdapValidationError):
    code = "referral-invalid"


class ReferralLoopError(ReferralError):
    code = "referral-loop"

    def __init__(self, message: str, *, cycle: tuple[str, ...]) -> None:
        super().__init__(message, details={"cycle": list(cycle)})
        self.cycle = cycle


class RevokedTargetError(ReferralError):
    code = "referral-target-revoked"


class ReferralDepthError(ReferralError):
    code = "referral-depth-exceeded"


class StaleResponseError(LdapValidationError):
    code = "stale-response-generation"


class SLOViolation(LdapValidationError):
    code = "slo-violation"
