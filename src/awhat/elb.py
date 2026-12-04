"""Load balancers: find one, then walk to its target groups and targets."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, Optional, Tuple

from .context import AwsContext
from .errors import RegionError
from .instances import fetch_instances
from .model import Hop, Match, name_tag

LB_KINDS = {
    "application": "application load balancer",
    "network": "network load balancer",
    "gateway": "gateway load balancer",
}


def account_from_arn(arn: Optional[str]) -> Optional[str]:
    parts = (arn or "").split(":")
    return parts[4] if len(parts) > 5 and parts[4] else None


# ------------------------------------------------------------------- lookups


def lb_by_name(ctx: AwsContext, region: str, name: str) -> Optional[Dict[str, Any]]:
    response = ctx.find("elbv2", region, "describe_load_balancers", Names=[name])
    balancers = (response or {}).get("LoadBalancers", [])
    return balancers[0] if balancers else None


def lb_by_arn(ctx: AwsContext, region: str, arn: str) -> Optional[Dict[str, Any]]:
    response = ctx.find("elbv2", region, "describe_load_balancers", LoadBalancerArns=[arn])
    balancers = (response or {}).get("LoadBalancers", [])
    return balancers[0] if balancers else None


def classic_by_name(ctx: AwsContext, region: str, name: str) -> Optional[Dict[str, Any]]:
    response = ctx.find("elb", region, "describe_load_balancers", LoadBalancerNames=[name])
    balancers = (response or {}).get("LoadBalancerDescriptions", [])
    return balancers[0] if balancers else None


def lb_by_dns(ctx: AwsContext, region: str, dns_name: str) -> Optional[Tuple[str, Dict[str, Any]]]:
    """Find a load balancer by its DNS name. Returns ("v2" | "classic", description).

    Neither API can filter by DNS name, so this lists every load balancer in the region.
    """
    wanted = _normalise_dns(dns_name)
    for balancer in ctx.pages("elbv2", region, "describe_load_balancers", "LoadBalancers"):
        if _normalise_dns(balancer.get("DNSName", "")) == wanted:
            return "v2", balancer
    for balancer in ctx.pages("elb", region, "describe_load_balancers", "LoadBalancerDescriptions"):
        if _normalise_dns(balancer.get("DNSName", "")) == wanted:
            return "classic", balancer
    return None


def _normalise_dns(name: str) -> str:
    name = name.rstrip(".").lower()
    for prefix in ("dualstack.", "ipv6."):
        if name.startswith(prefix):
            name = name[len(prefix) :]
    return name


# --------------------------------------------------------------------- chains


def lb_match(ctx: AwsContext, region: str, balancer: Dict[str, Any]) -> Match:
    """An ALB/NLB/GWLB with its target groups and their targets."""
    arn = balancer.get("LoadBalancerArn", "")
    state = (balancer.get("State") or {}).get("Code")
    zones = balancer.get("AvailabilityZones", [])
    hop = Hop(
        LB_KINDS.get(balancer.get("Type", ""), "load balancer"),
        balancer.get("LoadBalancerName", arn),
        [s for s in (balancer.get("Scheme"), state, balancer.get("DNSName")) if s],
        {
            "arn": arn,
            "dns_name": balancer.get("DNSName"),
            "scheme": balancer.get("Scheme"),
            "state": state,
            "availability_zones": [z.get("ZoneName") for z in zones],
            "security_groups": balancer.get("SecurityGroups", []),
        },
    )
    match = Match(
        chain=hop,
        account=account_from_arn(arn),
        region=region,
        vpc=balancer.get("VpcId"),
        subnets=[z.get("SubnetId") for z in zones],
        name=balancer.get("LoadBalancerName"),
    )
    try:
        groups = list(
            ctx.pages("elbv2", region, "describe_target_groups", "TargetGroups", LoadBalancerArn=arn)
        )
    except RegionError as exc:
        match.note(f"Target groups not shown: {exc.reason}.")
        return match
    if not groups:
        match.note("This load balancer has no target groups attached.")
    for group in groups:
        hop.add(target_group_hop(ctx, region, group, match))
    _label_instance_targets(ctx, region, hop, match)
    return match


def target_group_hop(ctx: AwsContext, region: str, group: Dict[str, Any], match: Match) -> Hop:
    protocol = group.get("Protocol")
    port = group.get("Port")
    listen = f"{protocol}:{port}" if protocol and port else protocol
    hop = Hop(
        "target group",
        group.get("TargetGroupName", group.get("TargetGroupArn", "")),
        [s for s in (listen, f"{group.get('TargetType')} targets" if group.get("TargetType") else None) if s],
        {
            "arn": group.get("TargetGroupArn"),
            "protocol": protocol,
            "port": port,
            "target_type": group.get("TargetType"),
            "vpc": group.get("VpcId"),
        },
    )
    try:
        response = ctx.find(
            "elbv2", region, "describe_target_health", TargetGroupArn=group["TargetGroupArn"]
        )
    except RegionError as exc:
        match.note(f"Targets not shown: {exc.reason}.")
        return hop
    if response is None:
        hop.summary.append("no longer exists")
        return hop
    states: Counter = Counter()
    for description in response.get("TargetHealthDescriptions", []):
        target = description.get("Target", {})
        health = description.get("TargetHealth", {})
        state = health.get("State", "unknown")
        states[state] += 1
        summary = [f"port {target['Port']}"] if target.get("Port") else []
        summary.append(state)
        if state != "healthy" and health.get("Reason"):
            summary.append(health["Reason"])
        hop.add(
            Hop(
                "target",
                target.get("Id", "?"),
                summary,
                {
                    "port": target.get("Port"),
                    "availability_zone": target.get("AvailabilityZone"),
                    "health": state,
                    "reason": health.get("Reason"),
                },
            )
        )
    if states:
        hop.summary.append(", ".join(f"{count} {state}" for state, count in sorted(states.items())))
    else:
        hop.summary.append("no registered targets")
    hop.attrs["health"] = dict(states)
    return hop


def _label_instance_targets(ctx: AwsContext, region: str, lb_hop: Hop, match: Match) -> None:
    """Add the Name tag to every target that is an EC2 instance, in one call."""
    targets = [
        target for group in lb_hop.children for target in group.children if target.id.startswith("i-")
    ]
    if not targets:
        return
    try:
        instances = fetch_instances(ctx, region, [t.id for t in targets])
    except RegionError as exc:
        match.note(f"Instance names not shown: {exc.reason}.")
        return
    for target in targets:
        instance = instances.get(target.id)
        if instance is None:
            continue
        target.kind = "EC2 instance"
        label = name_tag(instance)
        if label:
            target.summary.insert(0, label)
        target.attrs["name"] = label
        target.attrs["private_ip"] = instance.get("PrivateIpAddress")


def classic_match(ctx: AwsContext, region: str, balancer: Dict[str, Any]) -> Match:
    """A Classic Load Balancer with its registered instances.

    The classic API returns no ARN or owner, so the match has no account.
    """
    name = balancer.get("LoadBalancerName", "")
    hop = Hop(
        "classic load balancer",
        name,
        [s for s in (balancer.get("Scheme"), balancer.get("DNSName")) if s],
        {
            "dns_name": balancer.get("DNSName"),
            "scheme": balancer.get("Scheme"),
            "availability_zones": balancer.get("AvailabilityZones", []),
            "security_groups": balancer.get("SecurityGroups", []),
        },
    )
    match = Match(
        chain=hop,
        region=region,
        vpc=balancer.get("VPCId"),
        subnets=balancer.get("Subnets", []),
        name=name,
    )
    instance_ids = [i.get("InstanceId") for i in balancer.get("Instances", []) if i.get("InstanceId")]
    if not instance_ids:
        match.note("This load balancer has no registered instances.")
        return match
    health: Dict[str, str] = {}
    try:
        response = ctx.call("elb", region, "describe_instance_health", LoadBalancerName=name)
        health = {s["InstanceId"]: s.get("State", "") for s in response.get("InstanceStates", [])}
    except RegionError as exc:
        match.note(f"Instance health not shown: {exc.reason}.")
    try:
        instances = fetch_instances(ctx, region, instance_ids)
    except RegionError as exc:
        match.note(f"Instance names not shown: {exc.reason}.")
        instances = {}
    for instance_id in instance_ids:
        instance = instances.get(instance_id, {})
        summary = [s for s in (name_tag(instance), health.get(instance_id)) if s]
        hop.add(
            Hop(
                "EC2 instance",
                instance_id,
                summary,
                {"health": health.get(instance_id), "private_ip": instance.get("PrivateIpAddress")},
            )
        )
    return match


def target_group_match(ctx: AwsContext, region: str, group: Dict[str, Any]) -> Match:
    """A target group looked up on its own (from its ARN)."""
    match = Match(
        chain=Hop("target group", ""),
        account=account_from_arn(group.get("TargetGroupArn")),
        region=region,
        vpc=group.get("VpcId"),
        name=group.get("TargetGroupName"),
    )
    hop = target_group_hop(ctx, region, group, match)
    match.chain = match.subject = hop
    _label_instance_targets(ctx, region, Hop("", "", children=[hop]), match)
    balancers = group.get("LoadBalancerArns", [])
    if balancers:
        hop.summary.append("attached to " + ", ".join(a.split("/")[-2] for a in balancers if "/" in a))
    else:
        match.note("This target group is not attached to any load balancer.")
    return match
