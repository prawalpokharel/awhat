"""Work out what kind of thing the user typed, without calling AWS."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional, Tuple
from urllib.parse import urlsplit

IPV4 = "ipv4"
IPV6 = "ipv6"
HOSTNAME = "hostname"
ARN = "arn"
RESOURCE_ID = "resource-id"
UNKNOWN = "unknown"

# Resource ID prefix -> what AWS calls it. A prefix may contain hyphens.
ID_PREFIXES = {
    "i": "EC2 instance",
    "eni": "network interface",
    "sg": "security group",
    "vpc": "VPC",
    "subnet": "subnet",
    "vol": "EBS volume",
    "snap": "EBS snapshot",
    "ami": "AMI",
    "nat": "NAT gateway",
    "igw": "internet gateway",
    "rtb": "route table",
    "acl": "network ACL",
    "eipalloc": "Elastic IP",
    "vpce": "VPC endpoint",
    "pcx": "VPC peering connection",
    "tgw": "transit gateway",
}

_ID_RE = re.compile(r"^([a-z]+(?:-[a-z]+)*)-([0-9a-f]{8}|[0-9a-f]{17})$")
_LOOSE_ID_RE = re.compile(r"^([a-z]+(?:-[a-z]+)*)-[0-9a-f]{6,}$")
_NEAR_ID_RE = re.compile(r"^([a-z]+(?:-[a-z]+)*)-[0-9a-z]+$")
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_ARN_RE = re.compile(r"^arn:(aws[a-z-]*):([a-z0-9-]+):([a-z0-9-]*):(\d{12}|aws|):(.+)$")


@dataclass(frozen=True)
class ParsedArn:
    arn: str
    partition: str
    service: str
    region: str
    account: str
    resource: str

    @property
    def resource_type(self) -> str:
        """`instance` for `instance/i-1`, `function` for `function:name`, else ''."""
        match = re.match(r"^([A-Za-z0-9_-]+)[/:]", self.resource)
        return match.group(1) if match else ""

    @property
    def resource_id(self) -> str:
        """Everything after the resource type, or the whole resource if untyped."""
        rtype = self.resource_type
        return self.resource[len(rtype) + 1 :] if rtype else self.resource


@dataclass(frozen=True)
class Target:
    raw: str
    kind: str
    value: str
    description: str
    prefix: Optional[str] = None
    arn: Optional[ParsedArn] = None
    problem: Optional[str] = None

    @property
    def is_private_ip(self) -> bool:
        return self.kind in (IPV4, IPV6) and is_internal_address(self.value)


def parse_arn(text: str) -> Optional[ParsedArn]:
    match = _ARN_RE.match(text.strip())
    if not match:
        return None
    partition, service, region, account, resource = match.groups()
    return ParsedArn(text.strip(), partition, service, region, account, resource)


def split_resource_id(text: str) -> Optional[Tuple[str, str]]:
    """Return (prefix, label) when `text` is a resource ID awhat can look up."""
    match = _ID_RE.match(text)
    if match and match.group(1) in ID_PREFIXES:
        return match.group(1), ID_PREFIXES[match.group(1)]
    return None


def is_internal_address(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    # 100.64.0.0/10 is carrier-grade NAT space, widely used for EKS pod networks.
    return ip.is_private or (ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"))


def _as_ip(text: str) -> Optional[ipaddress._BaseAddress]:
    candidate = text
    bracketed = re.match(r"^\[([0-9a-fA-F:.]+)\](?::\d+)?$", candidate)
    if bracketed:
        candidate = bracketed.group(1)
    elif re.match(r"^\d{1,3}(\.\d{1,3}){3}:\d+$", candidate):
        candidate = candidate.rsplit(":", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _host_part(text: str) -> str:
    """The host from a URL or `host/path`, so pasted links work."""
    if "://" in text:
        try:
            return urlsplit(text).hostname or ""
        except ValueError:
            return ""
    return text.split("/", 1)[0]


def _as_hostname(text: str) -> Optional[str]:
    candidate = text
    if "://" in candidate:
        candidate = urlsplit(candidate).hostname or ""
    else:
        candidate = candidate.split("/", 1)[0]
        if re.match(r"^[^:]+:\d+$", candidate):
            candidate = candidate.rsplit(":", 1)[0]
    candidate = candidate.rstrip(".").lower()
    if not candidate or len(candidate) > 253 or "." not in candidate:
        return None
    labels = candidate.split(".")
    if labels[0] == "*":
        labels = labels[1:]
    if not labels or not all(_LABEL_RE.match(label) for label in labels):
        return None
    if labels[-1].isdigit():
        return None
    return candidate


def classify(raw: str) -> Target:
    """Classify one command-line argument. Never raises and never calls AWS."""
    text = (raw or "").strip()

    if text.lower().startswith("arn:"):
        arn = parse_arn(text)
        if arn:
            return Target(raw, ARN, arn.arn, f"ARN ({arn.service})", arn=arn)
        return Target(
            raw,
            UNKNOWN,
            text,
            "malformed ARN",
            problem="That starts with 'arn:' but is not a complete ARN. "
            "Expected arn:partition:service:region:account-id:resource.",
        )

    if "/" in text and "://" not in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            network = None
        if network is not None and network.num_addresses == 1:
            text = str(network.network_address)
        elif network is not None:
            return Target(
                raw,
                UNKNOWN,
                text,
                "CIDR block",
                problem="That is a CIDR block, not a single address. Pass one IP address from the range.",
            )

    ip = _as_ip(text) or _as_ip(_host_part(text))
    if ip is not None:
        scope = "private" if is_internal_address(str(ip)) else "public"
        if ip.version == 4:
            return Target(raw, IPV4, str(ip), f"{scope} IPv4 address")
        return Target(raw, IPV6, str(ip), f"{scope} IPv6 address")

    lowered = text.lower()
    known = split_resource_id(lowered)
    if known:
        prefix, label = known
        return Target(raw, RESOURCE_ID, lowered, f"{label} ID", prefix=prefix)
    near = _NEAR_ID_RE.match(lowered)
    if near and near.group(1) in ID_PREFIXES:
        prefix = near.group(1)
        problem = (
            f"'{prefix}-' is the prefix for {ID_PREFIXES[prefix]} IDs, but the part after it "
            "should be 8 or 17 hex characters (0-9, a-f). Check for a typo."
        )
        return Target(raw, UNKNOWN, lowered, "unrecognised resource ID", prefix=prefix, problem=problem)
    loose = _LOOSE_ID_RE.match(lowered)
    if loose and "." not in lowered:
        prefix = loose.group(1)
        supported = ", ".join(f"{p}-" for p in sorted(ID_PREFIXES))
        problem = (
            f"awhat does not know resource IDs starting with '{prefix}-'. "
            f"Supported prefixes: {supported}."
        )
        return Target(raw, UNKNOWN, lowered, "unrecognised resource ID", prefix=prefix, problem=problem)

    host = _as_hostname(text)
    if host:
        return Target(raw, HOSTNAME, host, "hostname")

    return Target(
        raw,
        UNKNOWN,
        text,
        "unrecognised input",
        problem="Could not tell what that is. Pass an IP address, a hostname, an ARN, or a "
        "resource ID such as i-0123456789abcdef0. Looking things up by name is not supported.",
    )
