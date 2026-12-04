"""Resource IDs (i-, sg-, eni-, vpc-, ...) -> the matching describe call."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence

from .classify import ID_PREFIXES, Target
from .context import AwsContext, failure_notes, split_regions, where_searched, widen_hint
from .eni import eni_match, nat_hop, owner_of
from .errors import RegionError
from .instances import fetch_instances, instance_hop, instance_match
from .model import Hop, Match, Report, name_tag, plural


def _one(ctx: AwsContext, region: str, operation: str, key: str, **params: Any) -> Optional[Dict[str, Any]]:
    """Describe a single resource by ID; None when it does not exist here."""
    response = ctx.find("ec2", region, operation, **params)
    items = (response or {}).get(key, [])
    return items[0] if items else None


def _base(region: str, resource: Dict[str, Any], hop: Hop, **overrides: Any) -> Match:
    match = Match(
        chain=hop,
        account=resource.get("OwnerId"),
        region=region,
        az=resource.get("AvailabilityZone"),
        vpc=resource.get("VpcId"),
        subnet=resource.get("SubnetId"),
        name=name_tag(resource),
    )
    for key, value in overrides.items():
        setattr(match, key, value)
    return match


# ----------------------------------------------------------- special handlers


def _instance(ctx: AwsContext, region: str, ident: str) -> Optional[Match]:
    instance = fetch_instances(ctx, region, [ident]).get(ident)
    if instance is None:
        return None
    match = instance_match(region, instance)
    for mapping in instance.get("BlockDeviceMappings", []):
        volume = (mapping.get("Ebs") or {}).get("VolumeId")
        if volume:
            match.chain.add(Hop("EBS volume", volume, [mapping.get("DeviceName") or ""]))
    return match


def _interface(ctx: AwsContext, region: str, ident: str) -> Optional[Match]:
    eni = _one(ctx, region, "describe_network_interfaces", "NetworkInterfaces", NetworkInterfaceIds=[ident])
    return eni_match(ctx, region, eni) if eni else None


def _security_group(ctx: AwsContext, region: str, ident: str) -> Optional[Match]:
    group = _one(ctx, region, "describe_security_groups", "SecurityGroups", GroupIds=[ident])
    if group is None:
        return None
    hop = Hop(
        "security group",
        ident,
        [
            group.get("GroupName", ""),
            plural(_rule_count(group.get("IpPermissions", [])), "inbound rule"),
            plural(_rule_count(group.get("IpPermissionsEgress", [])), "outbound rule"),
        ],
        {"group_name": group.get("GroupName"), "description": group.get("Description")},
    )
    match = _base(region, group, hop, name=name_tag(group) or group.get("GroupName"))
    try:
        interfaces = list(
            ctx.pages(
                "ec2",
                region,
                "describe_network_interfaces",
                "NetworkInterfaces",
                Filters=[{"Name": "group-id", "Values": [ident]}],
            )
        )
    except RegionError as exc:
        match.note(f"Users of this group not shown: {exc.reason}.")
        return match
    hop.attrs["network_interfaces"] = len(interfaces)
    if not interfaces:
        match.note(
            "No network interface uses this security group right now. References from other "
            "security groups and launch templates were not checked."
        )
    for eni in interfaces:
        owner = owner_of(eni)
        used_by = " ".join(s for s in (owner.label, owner.ident) if s)
        hop.add(
            Hop(
                "network interface",
                eni.get("NetworkInterfaceId", "?"),
                [s for s in (used_by, eni.get("PrivateIpAddress")) if s],
            )
        )
    return match


def _rule_count(permissions: List[Dict[str, Any]]) -> int:
    """Rules as the console counts them: one per source or destination."""
    total = 0
    for permission in permissions:
        sources = sum(
            len(permission.get(key, []))
            for key in ("IpRanges", "Ipv6Ranges", "PrefixListIds", "UserIdGroupPairs")
        )
        total += max(sources, 1)
    return total


def _vpc(ctx: AwsContext, region: str, ident: str) -> Optional[Match]:
    vpc = _one(ctx, region, "describe_vpcs", "Vpcs", VpcIds=[ident])
    if vpc is None:
        return None
    hop = Hop(
        "VPC",
        ident,
        [s for s in (name_tag(vpc), vpc.get("CidrBlock"), "default VPC" if vpc.get("IsDefault") else "", vpc.get("State")) if s],
        {"cidr": vpc.get("CidrBlock"), "is_default": vpc.get("IsDefault")},
    )
    match = _base(region, vpc, hop, vpc=ident)
    try:
        subnets = list(
            ctx.pages("ec2", region, "describe_subnets", "Subnets", Filters=[{"Name": "vpc-id", "Values": [ident]}])
        )
    except RegionError as exc:
        match.note(f"Subnets not shown: {exc.reason}.")
        return match
    for subnet in sorted(subnets, key=lambda s: (s.get("AvailabilityZone", ""), s.get("CidrBlock", ""))):
        hop.add(_subnet_hop(subnet))
    return match


def _free_addresses(count: int) -> str:
    return f"{count} free address" if count == 1 else f"{count} free addresses"


def _subnet_hop(subnet: Dict[str, Any]) -> Hop:
    summary = [
        name_tag(subnet),
        subnet.get("CidrBlock"),
        subnet.get("AvailabilityZone"),
        _free_addresses(subnet["AvailableIpAddressCount"]) if "AvailableIpAddressCount" in subnet else None,
    ]
    if subnet.get("MapPublicIpOnLaunch"):
        summary.append("auto-assigns public IPs")
    return Hop("subnet", subnet.get("SubnetId", "?"), [s for s in summary if s], {"cidr": subnet.get("CidrBlock")})


def _subnet(ctx: AwsContext, region: str, ident: str) -> Optional[Match]:
    subnet = _one(ctx, region, "describe_subnets", "Subnets", SubnetIds=[ident])
    if subnet is None:
        return None
    return _base(region, subnet, _subnet_hop(subnet), subnet=ident)


def _volume(ctx: AwsContext, region: str, ident: str) -> Optional[Match]:
    volume = _one(ctx, region, "describe_volumes", "Volumes", VolumeIds=[ident])
    if volume is None:
        return None
    summary = [
        name_tag(volume),
        f"{volume['Size']} GiB" if volume.get("Size") else None,
        volume.get("VolumeType"),
        volume.get("State"),
        "encrypted" if volume.get("Encrypted") else "not encrypted",
    ]
    hop = Hop("EBS volume", ident, [s for s in summary if s], {"size_gib": volume.get("Size")})
    match = _base(region, volume, hop)
    attached = [a for a in volume.get("Attachments", []) if a.get("InstanceId")]
    if not attached:
        match.note("This volume is not attached to any instance.")
        return match
    try:
        instances = fetch_instances(ctx, region, [a["InstanceId"] for a in attached])
    except RegionError as exc:
        instances = {}
        match.note(f"Instance details not shown: {exc.reason}.")
    for attachment in attached:
        instance = instances.get(attachment["InstanceId"])
        child = instance_hop(instance) if instance else Hop("EC2 instance", attachment["InstanceId"], [])
        child.summary.append(f"attached as {attachment.get('Device', '?')}")
        hop.add(child)
        if instance:
            match.account = match.account or instance.get("OwnerId")
            match.vpc = match.vpc or instance.get("VpcId")
            match.subnet = match.subnet or instance.get("SubnetId")
    return match


def _nat(ctx: AwsContext, region: str, ident: str) -> Optional[Match]:
    gateway = _one(ctx, region, "describe_nat_gateways", "NatGateways", NatGatewayIds=[ident])
    if gateway is None:
        return None
    hop = nat_hop(gateway)
    for address in gateway.get("NatGatewayAddresses", []):
        if address.get("NetworkInterfaceId"):
            hop.add(
                Hop(
                    "network interface",
                    address["NetworkInterfaceId"],
                    [s for s in (address.get("PrivateIp"), address.get("PublicIp")) if s],
                )
            )
    return _base(region, gateway, hop)


def _elastic_ip(ctx: AwsContext, region: str, ident: str) -> Optional[Match]:
    address = _one(ctx, region, "describe_addresses", "Addresses", AllocationIds=[ident])
    if address is None:
        return None
    hop = Hop(
        "Elastic IP",
        ident,
        [s for s in (name_tag(address), address.get("PublicIp")) if s],
        {"public_ip": address.get("PublicIp"), "private_ip": address.get("PrivateIpAddress")},
    )
    match = _base(region, address, hop, account=address.get("NetworkInterfaceOwnerId"))
    interface_id = address.get("NetworkInterfaceId")
    if not interface_id:
        match.note("This Elastic IP is reserved by the account but not attached to anything.")
        return match
    try:
        behind = _interface(ctx, region, interface_id)
    except RegionError as exc:
        behind = None
        match.note(f"Attachment not followed: {exc.reason}.")
    if behind is None:
        hop.add(Hop("network interface", interface_id, []))
        return match
    hop.add(behind.chain)
    match.notes.extend(behind.notes)
    match.fill_from(behind)
    return match


# ----------------------------------------------------------- generic handlers


@dataclass(frozen=True)
class Spec:
    operation: str
    id_param: str
    result_key: str
    summarise: Callable[[Dict[str, Any]], List[Optional[str]]]
    vpc: Callable[[Dict[str, Any]], Optional[str]] = lambda r: r.get("VpcId")
    account: Callable[[Dict[str, Any]], Optional[str]] = lambda r: r.get("OwnerId")


def _peering_side(info: Dict[str, Any]) -> str:
    where = ", ".join(s for s in (info.get("OwnerId"), info.get("Region")) if s)
    return " ".join(s for s in (info.get("VpcId"), info.get("CidrBlock"), f"({where})" if where else "") if s) or "unknown"


SPECS: Dict[str, Spec] = {
    "snap": Spec(
        "describe_snapshots",
        "SnapshotIds",
        "Snapshots",
        lambda r: [
            f"{r['VolumeSize']} GiB" if r.get("VolumeSize") else None,
            r.get("State"),
            f"of {r['VolumeId']}" if r.get("VolumeId") else None,
            r.get("Description"),
        ],
    ),
    "ami": Spec(
        "describe_images",
        "ImageIds",
        "Images",
        lambda r: [r.get("Name"), r.get("Architecture"), r.get("State"), "public" if r.get("Public") else "private"],
    ),
    "igw": Spec(
        "describe_internet_gateways",
        "InternetGatewayIds",
        "InternetGateways",
        lambda r: [
            "attached to " + ", ".join(a.get("VpcId", "?") for a in r.get("Attachments", []))
            if r.get("Attachments")
            else "not attached to any VPC"
        ],
        vpc=lambda r: (r.get("Attachments") or [{}])[0].get("VpcId"),
    ),
    "rtb": Spec(
        "describe_route_tables",
        "RouteTableIds",
        "RouteTables",
        lambda r: [
            "main route table" if any(a.get("Main") for a in r.get("Associations", [])) else None,
            plural(len(r.get("Routes", [])), "route"),
            plural(sum(1 for a in r.get("Associations", []) if a.get("SubnetId")), "subnet") + " associated",
        ],
    ),
    "acl": Spec(
        "describe_network_acls",
        "NetworkAclIds",
        "NetworkAcls",
        lambda r: [
            "default ACL" if r.get("IsDefault") else None,
            plural(len(r.get("Entries", [])), "rule"),
            plural(len(r.get("Associations", [])), "subnet") + " associated",
        ],
    ),
    "vpce": Spec(
        "describe_vpc_endpoints",
        "VpcEndpointIds",
        "VpcEndpoints",
        lambda r: [r.get("ServiceName"), r.get("VpcEndpointType"), r.get("State")],
    ),
    "pcx": Spec(
        "describe_vpc_peering_connections",
        "VpcPeeringConnectionIds",
        "VpcPeeringConnections",
        lambda r: [
            (r.get("Status") or {}).get("Code"),
            "requester " + _peering_side(r.get("RequesterVpcInfo") or {}),
            "accepter " + _peering_side(r.get("AccepterVpcInfo") or {}),
        ],
        vpc=lambda r: (r.get("RequesterVpcInfo") or {}).get("VpcId"),
        account=lambda r: (r.get("RequesterVpcInfo") or {}).get("OwnerId"),
    ),
    "tgw": Spec(
        "describe_transit_gateways",
        "TransitGatewayIds",
        "TransitGateways",
        lambda r: [r.get("State"), r.get("Description")],
    ),
}


def _generic(prefix: str) -> Callable[[AwsContext, str, str], Optional[Match]]:
    spec = SPECS[prefix]

    def handler(ctx: AwsContext, region: str, ident: str) -> Optional[Match]:
        resource = _one(ctx, region, spec.operation, spec.result_key, **{spec.id_param: [ident]})
        if resource is None:
            return None
        summary = [name_tag(resource)] + list(spec.summarise(resource))
        hop = Hop(ID_PREFIXES[prefix], ident, [s for s in summary if s])
        label = name_tag(resource) or (resource.get("Name") if isinstance(resource.get("Name"), str) else None)
        return _base(region, resource, hop, vpc=spec.vpc(resource), account=spec.account(resource), name=label)

    return handler


HANDLERS: Dict[str, Callable[[AwsContext, str, str], Optional[Match]]] = {
    "i": _instance,
    "eni": _interface,
    "sg": _security_group,
    "vpc": _vpc,
    "subnet": _subnet,
    "vol": _volume,
    "nat": _nat,
    "eipalloc": _elastic_ip,
}
HANDLERS.update({prefix: _generic(prefix) for prefix in SPECS})


# ------------------------------------------------------------------- resolver


def lookup_resource_id(
    ctx: AwsContext, prefix: str, ident: str, regions: Optional[Sequence[str]] = None
) -> "tuple[List[Match], List[Any]]":
    handler = HANDLERS[prefix]
    found, failures = ctx.each_region(lambda region: handler(ctx, region, ident), regions)
    return [match for _region, match in found], failures


def resolve_resource_id(ctx: AwsContext, target: Target, regions: Optional[Sequence[str]] = None) -> Report:
    report = Report(target.raw, target.kind, target.description)
    regions = list(regions) if regions is not None else ctx.regions()
    prefix = target.prefix or ""
    matches, failures = lookup_resource_id(ctx, prefix, target.value, regions)
    report.regions, report.regions_skipped = split_regions(regions, failures)
    report.matches = matches
    for note in failure_notes(failures):
        report.note(note)
    if not matches:
        if failures and not report.regions:
            raise failures[0]
        report.not_found = (
            f"No {ID_PREFIXES.get(prefix, 'resource')} {target.value} in "
            f"{where_searched(ctx, report.regions)} for this account. {widen_hint(ctx)}"
        )
    return report
