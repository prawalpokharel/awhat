"""Plain data structures shared by the resolvers and the renderer."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# What awhat established about a match, or about the report as a whole.
FOUND = "found"  # confirmed by an AWS lookup with these credentials
NOT_IN_ACCOUNT = "not_in_account"  # recognised, looked up, and absent from this account
NOT_LOOKED_UP = "not_looked_up"  # recognised from its shape only; no lookup exists for it
NOT_FOUND = "not_found"  # nothing matched


@dataclass
class Hop:
    """One step in the chain: a resource, and whatever sits behind it."""

    kind: str
    id: str
    summary: List[str] = field(default_factory=list)
    attrs: Dict[str, Any] = field(default_factory=dict)
    children: List["Hop"] = field(default_factory=list)

    def add(self, child: Optional["Hop"]) -> Optional["Hop"]:
        if child is not None:
            self.children.append(child)
        return child

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "id": self.id,
            "summary": [s for s in self.summary if s],
            "attrs": self.attrs,
            "children": [c.to_dict() for c in self.children],
        }


def join_subnets(subnets: List[str]) -> Optional[str]:
    """Subnets as one line of text: the first three, then a count."""
    subnets = [s for s in subnets if s]
    if not subnets:
        return None
    shown = ", ".join(subnets[:3])
    return shown if len(subnets) <= 3 else f"{shown} (+{len(subnets) - 3} more)"


@dataclass
class Match:
    """One place the thing was found, with where it lives.

    `chain` is the whole tree. `subject` is the hop that answers "what is it":
    for an IP address that is the owner of the network interface, not the
    interface itself.
    """

    chain: Hop
    account: Optional[str] = None
    region: Optional[str] = None
    az: Optional[str] = None
    vpc: Optional[str] = None
    subnet: Optional[str] = None
    name: Optional[str] = None
    notes: List[str] = field(default_factory=list)
    status: str = FOUND
    subnets: List[str] = field(default_factory=list)
    subject: Optional[Hop] = None

    def __post_init__(self) -> None:
        self.subnets = [s for s in self.subnets if s]
        if self.subnets and not self.subnet:
            self.subnet = join_subnets(self.subnets)
        if self.subject is None:
            self.subject = self.chain

    def fill_from(self, other: "Match") -> None:
        """Copy any location field this match is missing from another one."""
        for attr in ("account", "region", "az", "vpc", "subnet", "name"):
            if getattr(self, attr) is None:
                setattr(self, attr, getattr(other, attr))
        if not self.subnets:
            self.subnets = list(other.subnets)

    def note(self, text: str) -> None:
        if text and text not in self.notes:
            self.notes.append(text)

    def to_dict(self) -> Dict[str, Any]:
        subject = self.subject or self.chain
        return {
            "status": self.status,
            "subject": {"kind": subject.kind, "id": subject.id},
            "account": self.account,
            "region": self.region,
            "availability_zone": self.az,
            "vpc": self.vpc,
            "subnets": self.subnets or ([self.subnet] if self.subnet else []),
            "name": self.name,
            "chain": self.chain.to_dict(),
            "notes": self.notes,
        }


@dataclass
class DnsAnswer:
    """What the local resolver said about a hostname."""

    addresses: List[str] = field(default_factory=list)
    canonical: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {"addresses": self.addresses, "canonical": self.canonical, "error": self.error}


@dataclass
class Report:
    """Everything awhat found out about one argument."""

    query: str
    kind: str
    description: str
    matches: List[Match] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    regions: List[str] = field(default_factory=list)
    regions_skipped: List[str] = field(default_factory=list)
    dns: Optional[DnsAnswer] = None
    not_found: Optional[str] = None
    searched_as: Optional[Dict[str, str]] = None

    @property
    def status(self) -> str:
        statuses = {match.status for match in self.matches}
        for status in (FOUND, NOT_IN_ACCOUNT, NOT_LOOKED_UP):
            if status in statuses:
                return status
        return NOT_FOUND

    @property
    def found(self) -> bool:
        return self.status == FOUND

    def note(self, text: str) -> None:
        if text and text not in self.notes:
            self.notes.append(text)

    def to_dict(self) -> Dict[str, Any]:
        """The `--json` document. Every key is always present."""
        return {
            "query": self.query,
            "kind": self.kind,
            "description": self.description,
            "found": self.found,
            "status": self.status,
            "regions_searched": self.regions,
            "regions_skipped": self.regions_skipped,
            "searched_as": self.searched_as,
            "dns": self.dns.to_dict() if self.dns is not None else None,
            "matches": [m.to_dict() for m in self.matches],
            "notes": self.notes,
            "not_found": self.not_found if not self.found else None,
            "error": None,
        }


def name_tag(resource: Dict[str, Any]) -> Optional[str]:
    """The value of the Name tag on an EC2-style resource, if any."""
    for tag in resource.get("Tags") or resource.get("TagSet") or []:
        if tag.get("Key") == "Name" and tag.get("Value"):
            return tag["Value"]
    return None


def plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"
