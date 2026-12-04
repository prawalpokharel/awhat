"""Network interfaces: work out what owns one, then follow it.

Every private or public address in a VPC belongs to a network interface (ENI),
and AWS records the owner in the attachment, the interface type or the
description. This module turns that into "the thing behind this address".
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .context import AwsContext
from .elb import classic_by_name, classic_match, lb_by_name, lb_match
from .errors import RegionError
from .instances import fetch_instances, instance_hop
from .model import Hop, Match, name_tag

_UUID_TAIL = re.compile(r"-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
MAX_RDS_DNS_LOOKUPS = 40


@dataclass(frozen=True)
class Owner:
    """What an interface belongs to, read from the interface alone."""

    kind: str
    ident: str = ""
    label: str = ""


def owner_of(eni: Dict[str, Any]) -> Owner:
    """Identify the owner of a network interface without any further API call."""
    attachment = eni.get("Attachment") or {}
    description = eni.get("Description") or ""
    interface_type = eni.get("InterfaceType") or ""
    requester = eni.get("RequesterId") or ""

    # An ECS task's interface can be attached to the container instance that
    # hosts the task, so this has to come before the instance check.
    if description.startswith("arn:aws") and ":ecs:" in description:
        return Owner("ecs", description, "ECS task attachment")

    if attachment.get("InstanceId"):
        return Owner("instance", attachment["InstanceId"], "EC2 instance")

    nat = re.search(r"\bnat-[0-9a-f]+\b", description)
    if interface_type == "nat_gateway" or description.startswith("Interface for NAT Gateway"):
        return Owner("nat", nat.group(0) if nat else "", "NAT gateway")

    # Anyone can write "ELB ..." in a description, so only trust it on an
    # interface that AWS manages.
    managed_by_elb = (
        bool(eni.get("RequesterManaged"))
        or requester == "amazon-elb"
        or interface_type in ("network_load_balancer", "gateway_load_balancer")
    )
    if managed_by_elb and description.startswith("ELB "):
        path = description[4:].strip()
        parts = path.split("/")
        if len(parts) == 3 and parts[0] in ("app", "net", "gwy"):
            return Owner("elbv2", parts[1], "load balancer")
        return Owner("elb-classic", path, "classic load balancer")

    if interface_type == "lambda" or description.startswith("AWS Lambda VPC ENI"):
        name = description[len("AWS Lambda VPC ENI") :].lstrip("-: ")
        return Owner("lambda", _UUID_TAIL.sub("", name), "Lambda function")

    if description == "RDSNetworkInterface" or requester == "amazon-rds":
        return Owner("rds", "", "RDS instance")

    endpoint = re.search(r"\bvpce-[0-9a-f]+\b", description)
    if interface_type in ("vpc_endpoint", "gateway_load_balancer_endpoint") or endpoint:
        return Owner("vpc-endpoint", endpoint.group(0) if endpoint else "", "VPC endpoint")

    if description.startswith("ElastiCache"):
        return Owner("elasticache", description[len("ElastiCache") :].strip(), "ElastiCache node")

    if description.startswith("EFS mount target"):
        filesystem = re.search(r"\bfs-[0-9a-f]+\b", description)
        return Owner("efs", filesystem.group(0) if filesystem else "", "EFS mount target")

    if description.startswith("RedshiftNetworkInterface"):
        return Owner("redshift", "", "Redshift cluster")

    if interface_type == "transit_gateway" or description.startswith("Network Interface for Transit Gateway"):
        attach = re.search(r"\btgw-attach-[0-9a-f]+\b", description)
        return Owner("transit-gateway", attach.group(0) if attach else "", "transit gateway attachment")

    if interface_type == "global_accelerator_managed":
        return Owner("global-accelerator", "", "Global Accelerator endpoint")

    if eni.get("Status") == "available":
        return Owner("unattached", "", "not attached to anything")

    return Owner("other", description, "unrecognised owner")


def eni_hop(eni: Dict[str, Any], matched_ip: Optional[str] = None) -> Hop:
    association = eni.get("Association") or {}
    summary: List[str] = []
    label = name_tag(eni)
    if label:
        summary.append(label)
    if eni.get("Status"):
        summary.append(eni["Status"])
    private_ip = eni.get("PrivateIpAddress")
    public_ip = association.get("PublicIp")
    ipv6 = [a.get("Ipv6Address") for a in eni.get("Ipv6Addresses", [])]
    if matched_ip and matched_ip in ipv6:
        if private_ip:
            summary.append(f"private {private_ip}")
    elif matched_ip and matched_ip == public_ip and private_ip:
        summary.append(f"private {private_ip}")
    elif matched_ip and matched_ip != private_ip and matched_ip != public_ip:
        summary.append("secondary address")
        if private_ip:
            summary.append(f"primary {private_ip}")
    elif private_ip and not matched_ip:
        summary.append(private_ip)
    if public_ip and matched_ip != public_ip:
        summary.append(f"public {public_ip}")
    return Hop(
        "network interface",
        eni.get("NetworkInterfaceId", "?"),
        summary,
        {
            "status": eni.get("Status"),
            "interface_type": eni.get("InterfaceType"),
            "description": eni.get("Description"),
            "private_ip": private_ip,
            "public_ip": public_ip,
            "ipv6_addresses": ipv6,
            "private_dns_name": eni.get("PrivateDnsName"),
            "security_groups": [g.get("GroupId") for g in eni.get("Groups", [])],
            "requester_id": eni.get("RequesterId"),
        },
    )


def eni_match(ctx: AwsContext, region: str, eni: Dict[str, Any], matched_ip: Optional[str] = None) -> Match:
    """The chain for one network interface: the ENI, its owner, and what is behind that."""
    hop = eni_hop(eni, matched_ip)
    match = Match(
        chain=hop,
        account=eni.get("OwnerId"),
        region=region,
        az=eni.get("AvailabilityZone"),
        vpc=eni.get("VpcId"),
        subnet=eni.get("SubnetId"),
        name=name_tag(eni),
    )
    owner = owner_of(eni)
    try:
        _follow_owner(ctx, region, eni, owner, match)
    except RegionError as exc:
        if not hop.children:
            hop.add(Hop(owner.label, owner.ident or "?", ["details not shown"]))
        match.note(f"Could not look up the {owner.label}: {exc.reason}.")
    if hop.children:
        match.subject = hop.children[0]
    return match


def _follow_owner(ctx: AwsContext, region: str, eni: Dict[str, Any], owner: Owner, match: Match) -> None:
    hop = match.chain

    if owner.kind == "instance":
        instance = fetch_instances(ctx, region, [owner.ident]).get(owner.ident)
        if instance is None:
            hop.add(Hop("EC2 instance", owner.ident, ["no longer exists"]))
            return
        hop.add(instance_hop(instance))
        match.name = name_tag(instance) or match.name
        return

    if owner.kind == "nat":
        response = ctx.find("ec2", region, "describe_nat_gateways", NatGatewayIds=[owner.ident]) if owner.ident else None
        gateways = (response or {}).get("NatGateways", [])
        if not gateways:
            hop.add(Hop("NAT gateway", owner.ident or "?", []))
            return
        hop.add(nat_hop(gateways[0]))
        match.name = name_tag(gateways[0]) or match.name
        return

    if owner.kind == "elbv2":
        balancer = lb_by_name(ctx, region, owner.ident)
        if balancer is None:
            hop.add(Hop("load balancer", owner.ident, ["no longer exists"]))
            return
        behind = lb_match(ctx, region, balancer)
        hop.add(behind.chain)
        match.notes.extend(behind.notes)
        match.name = behind.name or match.name
        return

    if owner.kind == "elb-classic":
        balancer = classic_by_name(ctx, region, owner.ident)
        if balancer is None:
            hop.add(Hop("classic load balancer", owner.ident, ["no longer exists"]))
            return
        behind = classic_match(ctx, region, balancer)
        hop.add(behind.chain)
        match.notes.extend(behind.notes)
        match.name = behind.name or match.name
        return

    if owner.kind == "lambda":
        config = ctx.find("lambda", region, "get_function_configuration", FunctionName=owner.ident) if owner.ident else None
        if config:
            hop.add(lambda_hop(config))
            match.name = config.get("FunctionName") or match.name
        else:
            hop.add(Hop("Lambda function", owner.ident or "?", []))
        match.note(
            "Lambda network interfaces are shared: other functions with the same "
            "subnet and security groups may use this address too."
        )
        return

    if owner.kind == "rds":
        _follow_rds(ctx, region, eni, match)
        return

    if owner.kind == "vpc-endpoint":
        response = ctx.find("ec2", region, "describe_vpc_endpoints", VpcEndpointIds=[owner.ident]) if owner.ident else None
        endpoints = (response or {}).get("VpcEndpoints", [])
        if endpoints:
            endpoint = endpoints[0]
            hop.add(
                Hop(
                    "VPC endpoint",
                    endpoint.get("VpcEndpointId", owner.ident),
                    [s for s in (endpoint.get("ServiceName"), endpoint.get("State")) if s],
                    {"service_name": endpoint.get("ServiceName"), "type": endpoint.get("VpcEndpointType")},
                )
            )
            match.name = name_tag(endpoint) or match.name
        else:
            hop.add(Hop("VPC endpoint", owner.ident or "?", []))
        return

    if owner.kind == "unattached":
        match.note("This network interface exists but is not attached to anything.")
        return

    if owner.kind == "ecs":
        host = (eni.get("Attachment") or {}).get("InstanceId")
        hop.add(
            Hop(
                "ECS task attachment",
                owner.ident.split("/")[-1],
                ["awsvpc network mode", "task not identified"] + ([f"on {host}"] if host else []),
                {"attachment": owner.ident, "host_instance": host},
            )
        )
        match.note("awhat shows the ECS attachment ID from the interface; it does not look up the task or service.")
        return

    if owner.kind == "other":
        requester = eni.get("RequesterId")
        hop.add(
            Hop(
                "unrecognised owner",
                owner.ident or "(no description)",
                [f"requester {requester}"] if requester else [],
            )
        )
        match.note("awhat does not recognise what owns this interface; its description is shown as AWS returned it.")
        return

    # ElastiCache, EFS, Redshift, transit gateway: the description already
    # names the owner, so no further call is needed.
    hop.add(Hop(owner.label, owner.ident or "(not named)", []))


def _follow_rds(ctx: AwsContext, region: str, eni: Dict[str, Any], match: Match) -> None:
    """RDS interfaces do not name their database, so match by endpoint address."""
    addresses = {a.get("PrivateIpAddress") for a in eni.get("PrivateIpAddresses", [])}
    addresses.add(eni.get("PrivateIpAddress"))
    addresses.add((eni.get("Association") or {}).get("PublicIp"))
    addresses.discard(None)
    candidates = [
        db
        for db in ctx.pages("rds", region, "describe_db_instances", "DBInstances")
        if (db.get("DBSubnetGroup") or {}).get("VpcId") == eni.get("VpcId")
    ]
    for database in candidates[:MAX_RDS_DNS_LOOKUPS]:
        endpoint = (database.get("Endpoint") or {}).get("Address")
        if endpoint and addresses & set(ctx.dns(endpoint).addresses):
            match.chain.add(rds_instance_hop(database))
            match.name = database.get("DBInstanceIdentifier") or match.name
            return
    hop = match.chain.add(Hop("RDS instance", "(not identified)", ["RDS-managed interface"]))
    names = [db.get("DBInstanceIdentifier", "?") for db in candidates]
    if names:
        shown = ", ".join(names[:5]) + (f" (+{len(names) - 5} more)" if len(names) > 5 else "")
        hop.attrs["candidates"] = names
        match.note(
            f"Could not tell which database uses this interface (it may be a standby "
            f"or a proxy). Databases in this VPC: {shown}."
        )
    else:
        match.note("No RDS instances found in this VPC; the interface may belong to an RDS Proxy.")


# ----------------------------------------------------------- hops for owners


def nat_hop(gateway: Dict[str, Any]) -> Hop:
    addresses = gateway.get("NatGatewayAddresses", [])
    public = [a.get("PublicIp") for a in addresses if a.get("PublicIp")]
    summary = [s for s in (name_tag(gateway), gateway.get("ConnectivityType"), gateway.get("State")) if s]
    if public:
        summary.append("public " + ", ".join(public))
    return Hop(
        "NAT gateway",
        gateway.get("NatGatewayId", "?"),
        summary,
        {
            "state": gateway.get("State"),
            "connectivity_type": gateway.get("ConnectivityType"),
            "public_ips": public,
            "private_ips": [a.get("PrivateIp") for a in addresses if a.get("PrivateIp")],
        },
    )


def lambda_hop(config: Dict[str, Any]) -> Hop:
    return Hop(
        "Lambda function",
        config.get("FunctionName", "?"),
        [s for s in (config.get("Runtime") or config.get("PackageType"), config.get("State")) if s],
        {
            "arn": config.get("FunctionArn"),
            "runtime": config.get("Runtime"),
            "last_modified": config.get("LastModified"),
            "role": config.get("Role"),
        },
    )


def rds_instance_hop(database: Dict[str, Any]) -> Hop:
    endpoint = database.get("Endpoint") or {}
    engine = " ".join(s for s in (database.get("Engine"), database.get("EngineVersion")) if s)
    summary = [s for s in (engine, database.get("DBInstanceClass"), database.get("DBInstanceStatus")) if s]
    if database.get("MultiAZ"):
        summary.append("Multi-AZ")
    return Hop(
        "RDS instance",
        database.get("DBInstanceIdentifier", "?"),
        summary,
        {
            "arn": database.get("DBInstanceArn"),
            "endpoint": endpoint.get("Address"),
            "port": endpoint.get("Port"),
            "cluster": database.get("DBClusterIdentifier"),
            "publicly_accessible": database.get("PubliclyAccessible"),
        },
    )
