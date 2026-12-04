"""Small builders for realistic AWS API responses used across the tests."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

ACCOUNT = "123456789012"
REGION = "us-east-1"
VPC = "vpc-0aaa1111bbbb2222c"
SUBNET = "subnet-0aaa1111bbbb2222c"
SUBNET_B = "subnet-0ddd3333eeee4444f"
INSTANCE = "i-0123456789abcdef0"
INSTANCE_B = "i-0fedcba9876543210"
ENI = "eni-0a1b2c3d4e5f67890"
SG = "sg-0123456789abcdef0"
ALB_ARN = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:loadbalancer/app/prod-api/50dc6c495c0c9188"
ALB_DNS = "prod-api-1234567890.us-east-1.elb.amazonaws.com"
TG_ARN = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:targetgroup/prod-api-tg/73e2d6bc24d8a067"
WHEN = datetime(2026, 3, 14, 9, 30, tzinfo=timezone.utc)


def tags(name: Optional[str]) -> List[Dict[str, str]]:
    return [{"Key": "Name", "Value": name}] if name else []


def eni(
    eni_id: str = ENI,
    private_ip: str = "10.0.3.47",
    public_ip: Optional[str] = None,
    instance_id: Optional[str] = None,
    description: str = "",
    interface_type: str = "interface",
    requester_id: Optional[str] = None,
    status: str = "in-use",
    name: Optional[str] = None,
    secondary: Optional[List[str]] = None,
) -> Dict[str, Any]:
    interface: Dict[str, Any] = {
        "NetworkInterfaceId": eni_id,
        "OwnerId": ACCOUNT,
        "VpcId": VPC,
        "SubnetId": SUBNET,
        "AvailabilityZone": "us-east-1a",
        "Description": description,
        "InterfaceType": interface_type,
        "Status": status,
        "PrivateIpAddress": private_ip,
        "PrivateIpAddresses": [{"PrivateIpAddress": private_ip, "Primary": True}]
        + [{"PrivateIpAddress": ip, "Primary": False} for ip in secondary or []],
        "Groups": [{"GroupId": SG, "GroupName": "web"}],
        "TagSet": tags(name),
    }
    if public_ip:
        interface["Association"] = {"PublicIp": public_ip, "IpOwnerId": "amazon"}
    if instance_id:
        interface["Attachment"] = {"InstanceId": instance_id, "Status": "attached", "DeviceIndex": 0}
    if requester_id is None and description.startswith("ELB "):
        requester_id = "amazon-elb"
    if requester_id:
        interface["RequesterId"] = requester_id
        interface["RequesterManaged"] = True
    return interface


def instance(
    instance_id: str = INSTANCE,
    name: Optional[str] = "web-1",
    private_ip: str = "10.0.3.47",
    public_ip: Optional[str] = None,
    state: str = "running",
    volumes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    described: Dict[str, Any] = {
        "InstanceId": instance_id,
        "InstanceType": "t3.medium",
        "State": {"Code": 16, "Name": state},
        "PrivateIpAddress": private_ip,
        "VpcId": VPC,
        "SubnetId": SUBNET,
        "Placement": {"AvailabilityZone": "us-east-1a"},
        "SecurityGroups": [{"GroupId": SG, "GroupName": "web"}],
        "LaunchTime": WHEN,
        "Tags": tags(name),
        "BlockDeviceMappings": [
            {"DeviceName": f"/dev/xvd{chr(97 + i)}", "Ebs": {"VolumeId": volume}}
            for i, volume in enumerate(volumes or [])
        ],
    }
    if public_ip:
        described["PublicIpAddress"] = public_ip
    return described


def reservations(*instances: Dict[str, Any]) -> Dict[str, Any]:
    return {"Reservations": [{"OwnerId": ACCOUNT, "Instances": list(instances)}]} if instances else {"Reservations": []}


def instance_filter(*instance_ids: str) -> Dict[str, Any]:
    return {"Filters": [{"Name": "instance-id", "Values": sorted(instance_ids)}]}


def address_filter(name: str, address: str) -> Dict[str, Any]:
    return {"Filters": [{"Name": name, "Values": [address]}]}


def alb(name: str = "prod-api", arn: str = ALB_ARN, dns: str = ALB_DNS, kind: str = "application") -> Dict[str, Any]:
    return {
        "LoadBalancerArn": arn,
        "LoadBalancerName": name,
        "DNSName": dns,
        "Scheme": "internet-facing",
        "Type": kind,
        "VpcId": VPC,
        "State": {"Code": "active"},
        "AvailabilityZones": [
            {"ZoneName": "us-east-1a", "SubnetId": SUBNET},
            {"ZoneName": "us-east-1b", "SubnetId": SUBNET_B},
        ],
        "SecurityGroups": [SG],
    }


def target_group(name: str = "prod-api-tg", arn: str = TG_ARN, attached: bool = True) -> Dict[str, Any]:
    return {
        "TargetGroupArn": arn,
        "TargetGroupName": name,
        "Protocol": "HTTP",
        "Port": 8080,
        "VpcId": VPC,
        "TargetType": "instance",
        "LoadBalancerArns": [ALB_ARN] if attached else [],
    }


def health(*targets: "tuple[str, str]") -> Dict[str, Any]:
    descriptions = []
    for target_id, state in targets:
        entry: Dict[str, Any] = {"Target": {"Id": target_id, "Port": 8080}, "TargetHealth": {"State": state}}
        if state != "healthy":
            entry["TargetHealth"]["Reason"] = "Target.FailedHealthChecks"
        descriptions.append(entry)
    return {"TargetHealthDescriptions": descriptions}


def queue_alb_chain(aws: Any, by: str = "name") -> None:
    """Queue the calls made when following an ALB to its targets."""
    if by == "name":
        aws.expect("elbv2", "describe_load_balancers", {"LoadBalancers": [alb()]}, {"Names": ["prod-api"]})
    elif by == "arn":
        aws.expect("elbv2", "describe_load_balancers", {"LoadBalancers": [alb()]}, {"LoadBalancerArns": [ALB_ARN]})
    elif by == "dns":
        aws.expect("elbv2", "describe_load_balancers", {"LoadBalancers": [alb("other", ALB_ARN.replace("prod-api", "other"), "other-1.us-east-1.elb.amazonaws.com"), alb()]}, {})
    aws.expect("elbv2", "describe_target_groups", {"TargetGroups": [target_group()]}, {"LoadBalancerArn": ALB_ARN})
    aws.expect(
        "elbv2",
        "describe_target_health",
        health((INSTANCE, "healthy"), (INSTANCE_B, "unhealthy")),
        {"TargetGroupArn": TG_ARN},
    )
    aws.expect(
        "ec2",
        "describe_instances",
        reservations(instance(INSTANCE, "api-1"), instance(INSTANCE_B, "api-2", "10.0.3.48")),
        instance_filter(INSTANCE, INSTANCE_B),
    )


def hosted_zone(name: str = "example.com.", zone_id: str = "Z0123456789ABCDEFGHIJ", private: bool = False) -> Dict[str, Any]:
    return {
        "Id": f"/hostedzone/{zone_id}",
        "Name": name,
        "CallerReference": "ref",
        "Config": {"PrivateZone": private},
        "ResourceRecordSetCount": 4,
    }


def zones(*items: Dict[str, Any]) -> Dict[str, Any]:
    return {"HostedZones": list(items), "Marker": "", "IsTruncated": False, "MaxItems": "100"}


def records(*items: Dict[str, Any]) -> Dict[str, Any]:
    return {"ResourceRecordSets": list(items), "IsTruncated": False, "MaxItems": "50"}


def alias_record(name: str, target: str, record_type: str = "A") -> Dict[str, Any]:
    return {
        "Name": name,
        "Type": record_type,
        "AliasTarget": {"HostedZoneId": "Z35SXDOTRQ7X7K", "DNSName": target, "EvaluateTargetHealth": True},
    }


def value_record(name: str, record_type: str, *values: str) -> Dict[str, Any]:
    return {"Name": name, "Type": record_type, "TTL": 300, "ResourceRecords": [{"Value": v} for v in values]}


def record_query(zone_id: str, name: str) -> Dict[str, Any]:
    return {"HostedZoneId": f"/hostedzone/{zone_id}", "StartRecordName": name, "MaxItems": "50"}
