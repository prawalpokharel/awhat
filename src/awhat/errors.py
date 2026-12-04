"""Errors awhat reports to the user, each with its exit code."""

from __future__ import annotations

from typing import Optional

EXIT_OK = 0
EXIT_NOT_FOUND = 1
EXIT_USAGE = 2
EXIT_AWS = 3
EXIT_NOT_LOOKED_UP = 4
EXIT_INTERNAL = 70


class AwhatError(Exception):
    """Base class: `str(exc)` is the message shown to the user."""

    exit_code = EXIT_AWS
    kind = "error"
    hint: Optional[str] = None

    def __init__(self, message: str, hint: Optional[str] = None):
        super().__init__(message)
        if hint is not None:
            self.hint = hint


class UsageError(AwhatError):
    exit_code = EXIT_USAGE
    kind = "usage"


class MissingCredentials(AwhatError):
    """No usable AWS credentials at all. Nothing can be looked up."""

    kind = "missing_credentials"


class RegionError(AwhatError):
    """A failed AWS call. A multi-region search or a follow-up lookup survives it."""

    kind = "aws_error"

    def __init__(
        self,
        message: str,
        region: Optional[str] = None,
        hint: Optional[str] = None,
        reason: Optional[str] = None,
    ):
        super().__init__(message, hint)
        self.region = region
        self._reason = reason

    @property
    def reason(self) -> str:
        """The failure as a short clause for notes: no region, no full stop."""
        return self._reason or str(self).rstrip(".")


class RejectedCredentials(RegionError):
    """AWS refused the credentials (expired, invalid, or region not enabled)."""

    kind = "rejected_credentials"


class AccessDenied(RegionError):
    """The credentials work but lack permission for one API action."""

    kind = "access_denied"

    def __init__(self, action: str, region: Optional[str] = None, detail: str = ""):
        where = f" in {region}" if region and region != "global" else ""
        super().__init__(
            f"Access denied: these credentials are not allowed to call {action}{where}.",
            region,
            hint=f"Ask for the read-only IAM permission {action}.",
            reason=f"access denied for {action}",
        )
        self.action = action
        self.detail = detail


class ConnectionProblem(RegionError):
    """The AWS endpoint could not be reached."""

    kind = "connection"


class AwsCallFailed(RegionError):
    """Any other AWS error, such as throttling or an internal failure."""
