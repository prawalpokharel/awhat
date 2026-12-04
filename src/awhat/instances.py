"""EC2 instances: fetch them and describe them as a hop."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List

from .context import AwsContext
from .model import Hop, Match, name_tag


def fetch_instances(ctx: AwsContext, region: str, instance_ids: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    """Describe instances by ID. Unknown IDs are absent from the result.

    Uses a filter, not `InstanceIds`, because one terminated instance in a
    target group would otherwise fail the whole call.
    """
    wanted: List[str] = sorted(set(instance_ids))
    found: Dict[str, Dict[str, Any]] = {}
    for start in range(0, len(wanted), 200):
        batch = wanted[start : start + 200]
        reservations = ctx.pages(
            "ec2",
            region,
            "describe_instances",
            "Reservations",
            Filters=[{"Name": "instance-id", "Values": batch}],
        )
        for reservation in reservations:
            for instance in reservation.get("Instances", []):
                instance = dict(instance)
                instance.setdefault("OwnerId", reservation.get("OwnerId"))
                found[instance["InstanceId"]] = instance
    return found


def instance_hop(instance: Dict[str, Any]) -> Hop:
    state = (instance.get("State") or {}).get("Name")
    attrs = {
        "name": name_tag(instance),
        "instance_type": instance.get("InstanceType"),
        "state": state,
        "private_ip": instance.get("PrivateIpAddress"),
        "public_ip": instance.get("PublicIpAddress"),
        "availability_zone": (instance.get("Placement") or {}).get("AvailabilityZone"),
        "security_groups": [g.get("GroupId") for g in instance.get("SecurityGroups", [])],
        "iam_instance_profile": (instance.get("IamInstanceProfile") or {}).get("Arn"),
        "launch_time": _iso(instance.get("LaunchTime")),
    }
    summary = [name_tag(instance), instance.get("InstanceType"), state]
    return Hop(
        "EC2 instance",
        instance["InstanceId"],
        [s for s in summary if s],
        {k: v for k, v in attrs.items() if v not in (None, [], "")},
    )


def instance_match(region: str, instance: Dict[str, Any]) -> Match:
    hop = instance_hop(instance)
    if instance.get("PrivateIpAddress"):
        hop.summary.append(instance["PrivateIpAddress"])
    if instance.get("PublicIpAddress"):
        hop.summary.append(f"public {instance['PublicIpAddress']}")
    return Match(
        chain=hop,
        account=instance.get("OwnerId"),
        region=region,
        az=(instance.get("Placement") or {}).get("AvailabilityZone"),
        vpc=instance.get("VpcId"),
        subnet=instance.get("SubnetId"),
        name=name_tag(instance),
    )


def _iso(value: Any) -> Any:
    return value.isoformat() if hasattr(value, "isoformat") else value
