"""IP address -> network interface -> whatever owns it."""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .classify import Target
from .context import AwsContext, failure_notes, split_regions, where_searched, widen_hint
from .eni import eni_match
from .errors import RegionError
from .model import Hop, Match, Report, name_tag

# DescribeNetworkInterfaces filters, in the order worth trying for each case.
PRIVATE_V4 = ["addresses.private-ip-address"]
PUBLIC_V4 = ["association.public-ip", "addresses.association.public-ip"]
V6 = ["ipv6-addresses.ipv6-address"]


def filters_for(address: str, private: bool) -> List[str]:
    if ipaddress.ip_address(address).version == 6:
        return V6
    return PRIVATE_V4 + PUBLIC_V4 if private else PUBLIC_V4 + PRIVATE_V4


def find_interfaces(ctx: AwsContext, region: str, address: str, private: bool) -> List[Dict[str, Any]]:
    """Network interfaces in one region that hold this address."""
    for filter_name in filters_for(address, private):
        interfaces = list(
            ctx.pages(
                "ec2",
                region,
                "describe_network_interfaces",
                "NetworkInterfaces",
                Filters=[{"Name": filter_name, "Values": [address]}],
            )
        )
        if interfaces:
            return interfaces
    return []


def find_elastic_ip(ctx: AwsContext, region: str, address: str) -> Optional[Dict[str, Any]]:
    """An Elastic IP that is allocated to the account but attached to nothing."""
    response = ctx.call(
        "ec2", region, "describe_addresses", Filters=[{"Name": "public-ip", "Values": [address]}]
    )
    addresses = response.get("Addresses", [])
    return addresses[0] if addresses else None


def lookup_ip(
    ctx: AwsContext, address: str, private: bool, regions: Optional[Sequence[str]] = None
) -> Tuple[List[Match], List[str], List[RegionError]]:
    """Search the regions for an address. Returns (matches, notes, failures)."""

    def search(region: str) -> List[Match]:
        interfaces = find_interfaces(ctx, region, address, private)
        if interfaces:
            return [eni_match(ctx, region, eni, address) for eni in interfaces]
        if not private and ipaddress.ip_address(address).version == 4:
            try:
                elastic = find_elastic_ip(ctx, region, address)
            except RegionError:
                elastic = None  # an optional extra check; the interface search already ran
            if elastic:
                return [_elastic_ip_match(region, elastic)]
        return []

    found, failures = ctx.each_region(search, regions)
    matches = [match for _region, group in found for match in group]
    notes = failure_notes(failures)
    if len(matches) > 1 and private:
        notes.append(
            "This private address exists in more than one place. VPCs can reuse the "
            "same address range, so check the VPC of each match."
        )
    return matches, notes, failures


def _elastic_ip_match(region: str, elastic: Dict[str, Any]) -> Match:
    hop = Hop(
        "Elastic IP",
        elastic.get("AllocationId") or elastic.get("PublicIp", "?"),
        [s for s in (name_tag(elastic), "allocated, not associated") if s],
        {"public_ip": elastic.get("PublicIp"), "domain": elastic.get("Domain")},
    )
    return Match(
        chain=hop,
        region=region,
        name=name_tag(elastic),
        notes=["This Elastic IP is reserved by the account but not attached to anything."],
    )


def resolve_ip(ctx: AwsContext, target: Target) -> Report:
    report = Report(target.raw, target.kind, target.description)
    regions = ctx.regions()
    matches, notes, failures = lookup_ip(ctx, target.value, target.is_private_ip, regions)
    report.regions, report.regions_skipped = split_regions(regions, failures)
    report.matches = matches
    for note in notes:
        report.note(note)
    if not matches:
        if failures and not report.regions:
            raise failures[0]
        report.not_found = not_found_message(ctx, target.value, target.is_private_ip, report.regions)
    return report


def not_found_message(ctx: AwsContext, address: str, private: bool, searched: Sequence[str]) -> str:
    message = f"No network interface in this account holds {address} in {where_searched(ctx, searched)}. "
    message += widen_hint(ctx)
    if not private:
        message += " It may also not be an AWS-hosted address at all; awhat does not check AWS's published IP ranges."
    return message
