"""The one place awhat talks to AWS and to DNS.

Every AWS call goes through `AwsContext.call`, `pages` or `find`, which turn
botocore's exceptions into the small set of errors in `awhat.errors`. Tests
replace `client_factory` and `dns_resolver`, so nothing here needs a real account.
"""

from __future__ import annotations

import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    HTTPClientError,
    NoCredentialsError,
    NoRegionError,
    PartialCredentialsError,
    StubResponseError,
)
from botocore.exceptions import ConnectionError as BotoConnectionError

from . import __version__
from .errors import (
    AccessDenied,
    AwhatError,
    AwsCallFailed,
    ConnectionProblem,
    MissingCredentials,
    RegionError,
    RejectedCredentials,
    UsageError,
)
from .model import DnsAnswer

# Services that have one global endpoint; awhat shows their region as "global".
GLOBAL_SERVICES = {"route53": "us-east-1", "iam": "us-east-1", "cloudfront": "us-east-1"}

# boto3 client name -> IAM action prefix, where the two differ.
IAM_PREFIX = {"elbv2": "elasticloadbalancing", "elb": "elasticloadbalancing"}

ACCESS_DENIED_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "AccessDeniedFault",
    "UnauthorizedOperation",
    "Client.UnauthorizedOperation",
    "AuthorizationError",
    "AuthorizationErrorException",
    "NotAuthorized",
}
REJECTED_CODES = {
    "AuthFailure",
    "ExpiredToken",
    "ExpiredTokenException",
    "RequestExpired",
    "InvalidClientTokenId",
    "UnrecognizedClientException",
    "InvalidSignatureException",
    "SignatureDoesNotMatch",
    "InvalidAccessKeyId",
    "OptInRequired",
}
THROTTLE_CODES = {
    "Throttling",
    "ThrottlingException",
    "ThrottledException",
    "RequestLimitExceeded",
    "TooManyRequestsException",
    "RequestThrottled",
    "SlowDown",
    "PriorRequestNotComplete",
}
NOT_FOUND_CODES = {"NoSuchEntity", "NoSuchBucket", "NoSuchHostedZone", "404", "NotFound"}
NOT_FOUND_SUFFIXES = ("NotFound", "NotFoundException", "NotFoundFault", ".Malformed")

SSO_ERRORS = {"SSOTokenLoadError", "UnauthorizedSSOTokenError", "TokenRetrievalError", "SSOError"}


def is_not_found(exc: BaseException) -> bool:
    """True when a ClientError just means "no such resource here"."""
    if not isinstance(exc, ClientError):
        return False
    code = str(exc.response.get("Error", {}).get("Code", ""))
    return code in NOT_FOUND_CODES or code.endswith(NOT_FOUND_SUFFIXES)


def system_dns(hostname: str) -> DnsAnswer:
    """Resolve a hostname with the machine's own resolver."""
    try:
        infos = socket.getaddrinfo(
            hostname, None, type=socket.SOCK_STREAM, flags=socket.AI_CANONNAME
        )
    except socket.gaierror as exc:
        return DnsAnswer(error=exc.strerror or str(exc))
    except OSError as exc:  # pragma: no cover - platform specific
        return DnsAnswer(error=str(exc))
    addresses: List[str] = []
    canonical: Optional[str] = None
    for _family, _type, _proto, canonname, sockaddr in infos:
        if canonname and canonical is None:
            canonical = canonname.rstrip(".").lower()
        address = sockaddr[0].split("%", 1)[0]
        if address not in addresses:
            addresses.append(address)
    if canonical == hostname.rstrip(".").lower():
        canonical = None
    return DnsAnswer(addresses=addresses, canonical=canonical)


class AwsContext:
    """Session, cached clients, region selection and error translation."""

    def __init__(
        self,
        session: Any = None,
        regions: Optional[Sequence[str]] = None,
        all_regions: bool = False,
        profile: Optional[str] = None,
        client_factory: Optional[Callable[[str, str], Any]] = None,
        dns_resolver: Callable[[str], DnsAnswer] = system_dns,
        default_region: Optional[str] = None,
        max_workers: int = 8,
    ):
        self._session = session
        self._explicit_regions = list(dict.fromkeys(regions or []))
        self.all_regions = all_regions
        self.profile = profile
        self._client_factory = client_factory
        self._dns_resolver = dns_resolver
        self._default_region = default_region
        self._clients: Dict[Tuple[str, str], Any] = {}
        self._lock = threading.Lock()
        self._resolved_regions: Optional[List[str]] = None
        self._max_workers = max_workers
        self._caller: Optional[Dict[str, str]] = None
        self._caller_checked = False

    # ------------------------------------------------------------------ clients

    @property
    def default_region(self) -> Optional[str]:
        if self._default_region:
            return self._default_region
        if self._session is not None:
            return self._session.region_name
        return None

    def _region_for(self, service: str, region: Optional[str]) -> str:
        return GLOBAL_SERVICES.get(service) or region or self.default_region or "us-east-1"

    def client(self, service: str, region: Optional[str] = None) -> Any:
        region = self._region_for(service, region)
        key = (service, region)
        with self._lock:
            if key not in self._clients:
                if self._client_factory is not None:
                    self._clients[key] = self._client_factory(service, region)
                else:
                    config = Config(
                        retries={"max_attempts": 4, "mode": "standard"},
                        connect_timeout=6,
                        read_timeout=30,
                        user_agent_extra=f"awhat/{__version__}",
                    )
                    try:
                        self._clients[key] = self._session.client(
                            service, region_name=region, config=config
                        )
                    except NoRegionError:
                        raise UsageError(
                            "No AWS region configured.",
                            hint="Pass --region, use --all-regions, or set AWS_REGION.",
                        )
                    except BotoCoreError as exc:
                        # Typically a malformed region name or a broken profile.
                        translated = self._translate(exc, service, region, "")
                        raise translated or UsageError(
                            str(exc),
                            hint="Region names look like us-east-1. Pass one per --region flag.",
                        ) from exc
            return self._clients[key]

    # -------------------------------------------------------------------- calls

    def call(self, service: str, region: Optional[str], operation: str, **params: Any) -> Dict[str, Any]:
        """Make one API call. `operation` is the boto3 method name."""
        client = self.client(service, region)
        try:
            return getattr(client, operation)(**params)
        except (ClientError, BotoCoreError) as exc:
            translated = self._translate(exc, service, region, operation)
            if translated is None:
                raise
            raise translated from exc

    def pages(
        self, service: str, region: Optional[str], operation: str, key: str, **params: Any
    ) -> Iterator[Dict[str, Any]]:
        """Iterate over every item under `key` across all pages of a list call."""
        client = self.client(service, region)
        try:
            if client.can_paginate(operation):
                for page in client.get_paginator(operation).paginate(**params):
                    for item in _dig(page, key):
                        yield item
            else:
                for item in _dig(getattr(client, operation)(**params), key):
                    yield item
        except (ClientError, BotoCoreError) as exc:
            translated = self._translate(exc, service, region, operation)
            if translated is None:
                raise
            raise translated from exc

    def find(self, service: str, region: Optional[str], operation: str, **params: Any) -> Optional[Dict[str, Any]]:
        """Like `call`, but returns None when AWS says the resource does not exist."""
        try:
            return self.call(service, region, operation, **params)
        except ClientError as exc:
            if is_not_found(exc):
                return None
            raise

    def _translate(self, exc: BaseException, service: str, region: Optional[str], operation: str) -> Optional[AwhatError]:
        """Map a botocore exception to an awhat error, or None to leave it alone.

        "Not found" ClientErrors are deliberately left alone: `find` handles them.
        """
        region = self._region_for(service, region)
        shown = "global" if service in GLOBAL_SERVICES else region
        where = f" in {shown}" if shown != "global" else ""
        if isinstance(exc, StubResponseError):
            return None  # a test queued the wrong thing; let it fail loudly
        if isinstance(exc, (NoCredentialsError, PartialCredentialsError)):
            profile = f" for profile '{self.profile}'" if self.profile else ""
            return MissingCredentials(
                f"No AWS credentials found{profile}.",
                hint="Run `aws configure` or `aws sso login`, set AWS_PROFILE, or pass --profile.",
            )
        if type(exc).__name__ in SSO_ERRORS:
            profile = f" --profile {self.profile}" if self.profile else ""
            return MissingCredentials(
                "Your AWS login session is missing or has expired.",
                hint=f"Run `aws sso login{profile}` and try again.",
            )
        if type(exc).__name__ == "CredentialRetrievalError":
            return MissingCredentials(
                f"Could not obtain AWS credentials: {exc}",
                hint="Check the credential_process or credential provider configured for this profile.",
            )
        if isinstance(exc, (HTTPClientError, BotoConnectionError)):
            return ConnectionProblem(
                f"Could not reach the AWS {service} endpoint{where}.",
                region,
                hint="Check your network connection and that the region name is right.",
                reason=f"could not reach the {service} endpoint",
            )
        if isinstance(exc, ClientError):
            error = exc.response.get("Error", {})
            code = str(error.get("Code", ""))
            api = getattr(exc, "operation_name", "") or _pascal(operation)
            action = f"{IAM_PREFIX.get(service, service)}:{api}"
            if code in ACCESS_DENIED_CODES:
                return AccessDenied(action, shown, str(error.get("Message", "")))
            if code in REJECTED_CODES:
                return RejectedCredentials(
                    f"AWS rejected these credentials{where} ({code}).",
                    region,
                    hint="They may be expired or invalid, or the region may not be enabled "
                    "for this account. Refresh them (for example `aws sso login`) and try again.",
                    reason=f"AWS rejected these credentials ({code})",
                )
            if code in THROTTLE_CODES:
                return AwsCallFailed(
                    f"AWS throttled {action}{where} ({code}).",
                    region,
                    hint="Wait a moment and try again, or search fewer regions at once.",
                    reason=f"{action} was throttled",
                )
            if not is_not_found(exc):
                message = str(error.get("Message", ""))
                detail = f"{code}: {message}" if message else code
                return AwsCallFailed(
                    f"AWS returned an error{where}: {detail}",
                    region,
                    reason=f"{action} failed ({detail})",
                )
        return None

    # ------------------------------------------------------------------ regions

    def regions(self) -> List[str]:
        """The regions to search, per --region / --all-regions / the profile default."""
        if self._resolved_regions is not None:
            return self._resolved_regions
        if self.all_regions:
            bootstrap = (self._explicit_regions or [None])[0] or self.default_region or "us-east-1"
            response = self.call("ec2", bootstrap, "describe_regions")
            found = sorted(r["RegionName"] for r in response.get("Regions", []))
            self._resolved_regions = found or [bootstrap]
        elif self._explicit_regions:
            self._resolved_regions = list(self._explicit_regions)
        elif self.default_region:
            self._resolved_regions = [self.default_region]
        else:
            raise UsageError(
                "No AWS region to search.",
                hint="Pass --region (repeatable), use --all-regions, or set AWS_REGION.",
            )
        return self._resolved_regions

    def each_region(
        self, fn: Callable[[str], Any], regions: Optional[Sequence[str]] = None
    ) -> Tuple[List[Tuple[str, Any]], List[RegionError]]:
        """Run `fn(region)` in every region, in parallel.

        Returns (results, failures). A region whose call fails for any reason
        is recorded as a failure, not raised, so one bad region cannot hide a
        hit in another. Missing credentials still raise: no region would work.
        """
        regions = list(regions) if regions is not None else self.regions()
        results: List[Tuple[str, Any]] = []
        failures: List[RegionError] = []

        def run(region: str) -> Tuple[str, Any, Optional[RegionError]]:
            try:
                return region, fn(region), None
            except RegionError as exc:
                exc.region = region
                return region, None, exc
            except StubResponseError:
                raise
            except ClientError as exc:
                error = exc.response.get("Error", {})
                detail = f"{error.get('Code')}: {error.get('Message')}"
                return region, None, AwsCallFailed(f"AWS returned an error in {region}: {detail}", region, reason=detail)
            except BotoCoreError as exc:
                return region, None, AwsCallFailed(f"AWS request failed in {region}: {exc}", region, reason=str(exc))

        if len(regions) <= 1:
            outcomes = [run(r) for r in regions]
        else:
            with ThreadPoolExecutor(max_workers=min(self._max_workers, len(regions))) as pool:
                outcomes = list(pool.map(run, regions))
        for region, value, failure in outcomes:
            if failure is not None:
                failures.append(failure)
            elif value:
                results.append((region, value))
        return results, failures

    # ----------------------------------------------------------------- identity

    def caller(self) -> Optional[Dict[str, str]]:
        """The account and identity these credentials belong to, if AWS will say.

        Best effort and cached. `sts:GetCallerIdentity` needs no IAM permission.
        """
        if not self._caller_checked:
            self._caller_checked = True
            try:
                response = self.call("sts", None, "get_caller_identity")
                self._caller = {"account": response.get("Account", ""), "arn": response.get("Arn", "")}
            except StubResponseError:
                self._caller = None
            except (AwhatError, ClientError, BotoCoreError):
                self._caller = None
        return self._caller

    # ---------------------------------------------------------------------- dns

    def dns(self, hostname: str) -> DnsAnswer:
        return self._dns_resolver(hostname)


def _dig(page: Dict[str, Any], key: str) -> List[Any]:
    """Follow a dotted key such as `DistributionList.Items` into a response."""
    value: Any = page
    for part in key.split("."):
        if not isinstance(value, dict):
            return []
        value = value.get(part)
    return value or []


def _pascal(method: str) -> str:
    return "".join(part.capitalize() for part in method.split("_"))


def failure_notes(failures: Sequence[RegionError]) -> List[str]:
    """One short line per region that could not be searched."""
    return [f"Skipped {failure.region}: {failure.reason}." for failure in failures]


def split_regions(regions: Sequence[str], failures: Sequence[RegionError]) -> Tuple[List[str], List[str]]:
    """(regions actually searched, regions skipped because their call failed)."""
    skipped = [failure.region for failure in failures if failure.region]
    return [region for region in regions if region not in skipped], skipped


def where_searched(ctx: "AwsContext", searched: Sequence[str]) -> str:
    """How to name the regions searched in a not-found message."""
    if ctx.all_regions:
        return f"any of the {len(searched)} enabled regions"
    return ", ".join(searched) if searched else "any region"


def widen_hint(ctx: "AwsContext") -> str:
    """What to try next after a miss: never the flag that was just used."""
    if ctx.all_regions:
        return "It is probably in another account (try --profile)."
    return "It may be in another region or account (try --all-regions or --profile)."
