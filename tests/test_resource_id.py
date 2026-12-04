import pytest
from builders import ACCOUNT, ENI, INSTANCE, SG, SUBNET, SUBNET_B, VPC, eni, instance, instance_filter, reservations

from awhat.classify import ID_PREFIXES, classify
from awhat.errors import AccessDenied
from awhat.render import render_text
from awhat.resource_id import HANDLERS, resolve_resource_id

VOLUME = "vol-0aaa1111bbbb2222c"


def chain(hop):
    out = [(hop.kind, hop.id)]
    for child in hop.children:
        out.extend(chain(child))
    return out


def test_every_known_prefix_has_a_handler():
    assert set(HANDLERS) == set(ID_PREFIXES)


def test_instance_id(aws):
    aws.expect(
        "ec2",
        "describe_instances",
        reservations(instance(public_ip="54.210.1.2", volumes=[VOLUME])),
        instance_filter(INSTANCE),
    )

    report = resolve_resource_id(aws.ctx, classify(INSTANCE))

    match = report.matches[0]
    assert chain(match.chain) == [("EC2 instance", INSTANCE), ("EBS volume", VOLUME)]
    assert match.chain.summary == ["web-1", "t3.medium", "running", "10.0.3.47", "public 54.210.1.2"]
    assert (match.account, match.vpc, match.subnet, match.az, match.name) == (ACCOUNT, VPC, SUBNET, "us-east-1a", "web-1")


def test_instance_id_not_found(aws):
    aws.expect("ec2", "describe_instances", reservations(), instance_filter(INSTANCE))

    report = resolve_resource_id(aws.ctx, classify(INSTANCE))

    assert not report.found
    assert f"No EC2 instance {INSTANCE} in us-east-1" in report.not_found
    assert "--all-regions" in render_text(report)


def test_network_interface_id_follows_to_its_owner(aws):
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        {"NetworkInterfaces": [eni(instance_id=INSTANCE)]},
        {"NetworkInterfaceIds": [ENI]},
    )
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE))

    match = resolve_resource_id(aws.ctx, classify(ENI)).matches[0]

    assert chain(match.chain) == [("network interface", ENI), ("EC2 instance", INSTANCE)]
    assert "10.0.3.47" in match.chain.summary


def test_security_group_lists_what_uses_it(aws):
    aws.expect(
        "ec2",
        "describe_security_groups",
        {
            "SecurityGroups": [
                {
                    "GroupId": SG,
                    "GroupName": "web",
                    "Description": "web tier",
                    "OwnerId": ACCOUNT,
                    "VpcId": VPC,
                    "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}, {"CidrIp": "192.168.0.0/16"}]}],
                    "IpPermissionsEgress": [{"IpProtocol": "-1"}],
                }
            ]
        },
        {"GroupIds": [SG]},
    )
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        {
            "NetworkInterfaces": [
                eni(instance_id=INSTANCE),
                eni("eni-0bbbbbbbbbbbbbbbb", "10.0.1.20", description="ELB app/prod-api/50dc6c495c0c9188"),
            ]
        },
        {"Filters": [{"Name": "group-id", "Values": [SG]}]},
    )

    match = resolve_resource_id(aws.ctx, classify(SG)).matches[0]

    assert match.chain.summary == ["web", "2 inbound rules", "1 outbound rule"]
    assert match.chain.children[0].summary == [f"EC2 instance {INSTANCE}", "10.0.3.47"]
    assert match.chain.children[1].summary == ["load balancer prod-api", "10.0.1.20"]
    assert (match.vpc, match.name) == (VPC, "web")


def test_unused_security_group_is_flagged(aws):
    aws.expect(
        "ec2",
        "describe_security_groups",
        {"SecurityGroups": [{"GroupId": SG, "GroupName": "old", "OwnerId": ACCOUNT, "VpcId": VPC}]},
    )
    aws.expect("ec2", "describe_network_interfaces", {"NetworkInterfaces": []})

    match = resolve_resource_id(aws.ctx, classify(SG)).matches[0]

    assert any("No network interface uses this security group" in note for note in match.notes)


def test_security_group_not_found_error_code_means_not_found(aws):
    aws.fail("ec2", "describe_security_groups", "InvalidGroup.NotFound")

    report = resolve_resource_id(aws.ctx, classify(SG))

    assert not report.found
    assert "No security group" in report.not_found


def test_volume_follows_to_the_instance_it_is_attached_to(aws):
    aws.expect(
        "ec2",
        "describe_volumes",
        {
            "Volumes": [
                {
                    "VolumeId": VOLUME,
                    "Size": 100,
                    "VolumeType": "gp3",
                    "State": "in-use",
                    "Encrypted": True,
                    "AvailabilityZone": "us-east-1a",
                    "Attachments": [{"InstanceId": INSTANCE, "Device": "/dev/xvda", "State": "attached"}],
                }
            ]
        },
        {"VolumeIds": [VOLUME]},
    )
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE))

    match = resolve_resource_id(aws.ctx, classify(VOLUME)).matches[0]

    assert match.chain.summary == ["100 GiB", "gp3", "in-use", "encrypted"]
    assert match.chain.children[0].summary == ["web-1", "t3.medium", "running", "attached as /dev/xvda"]
    assert (match.account, match.vpc, match.az) == (ACCOUNT, VPC, "us-east-1a")


def test_unattached_volume(aws):
    aws.expect("ec2", "describe_volumes", {"Volumes": [{"VolumeId": VOLUME, "Size": 8, "State": "available"}]})

    match = resolve_resource_id(aws.ctx, classify(VOLUME)).matches[0]

    assert match.notes == ["This volume is not attached to any instance."]


def test_vpc_lists_its_subnets(aws):
    aws.expect(
        "ec2",
        "describe_vpcs",
        {"Vpcs": [{"VpcId": VPC, "CidrBlock": "10.0.0.0/16", "IsDefault": False, "State": "available", "OwnerId": ACCOUNT, "Tags": [{"Key": "Name", "Value": "prod"}]}]},
        {"VpcIds": [VPC]},
    )
    aws.expect(
        "ec2",
        "describe_subnets",
        {
            "Subnets": [
                {"SubnetId": SUBNET_B, "CidrBlock": "10.0.2.0/24", "AvailabilityZone": "us-east-1b", "AvailableIpAddressCount": 250},
                {"SubnetId": SUBNET, "CidrBlock": "10.0.1.0/24", "AvailabilityZone": "us-east-1a", "AvailableIpAddressCount": 12, "MapPublicIpOnLaunch": True},
            ]
        },
        {"Filters": [{"Name": "vpc-id", "Values": [VPC]}]},
    )

    match = resolve_resource_id(aws.ctx, classify(VPC)).matches[0]

    assert match.chain.summary == ["prod", "10.0.0.0/16", "available"]
    assert [c.id for c in match.chain.children] == [SUBNET, SUBNET_B]
    assert match.chain.children[0].summary == ["10.0.1.0/24", "us-east-1a", "12 free addresses", "auto-assigns public IPs"]
    assert (match.vpc, match.name) == (VPC, "prod")


def test_subnet(aws):
    aws.expect(
        "ec2",
        "describe_subnets",
        {"Subnets": [{"SubnetId": SUBNET, "VpcId": VPC, "CidrBlock": "10.0.1.0/24", "AvailabilityZone": "us-east-1a", "AvailableIpAddressCount": 12, "OwnerId": ACCOUNT}]},
        {"SubnetIds": [SUBNET]},
    )

    match = resolve_resource_id(aws.ctx, classify(SUBNET)).matches[0]

    assert (match.vpc, match.subnet, match.az) == (VPC, SUBNET, "us-east-1a")


def test_nat_gateway(aws):
    nat_id = "nat-0aaa1111bbbb2222c"
    aws.expect(
        "ec2",
        "describe_nat_gateways",
        {"NatGateways": [{"NatGatewayId": nat_id, "State": "available", "ConnectivityType": "public", "VpcId": VPC, "SubnetId": SUBNET, "NatGatewayAddresses": [{"PublicIp": "3.3.3.3", "PrivateIp": "10.0.1.5", "NetworkInterfaceId": ENI}]}]},
        {"NatGatewayIds": [nat_id]},
    )

    match = resolve_resource_id(aws.ctx, classify(nat_id)).matches[0]

    assert chain(match.chain) == [("NAT gateway", nat_id), ("network interface", ENI)]
    assert (match.vpc, match.subnet) == (VPC, SUBNET)


def test_elastic_ip_follows_its_attachment(aws):
    allocation = "eipalloc-0aaa1111bbbb2222c"
    aws.expect(
        "ec2",
        "describe_addresses",
        {"Addresses": [{"AllocationId": allocation, "PublicIp": "3.3.3.3", "NetworkInterfaceId": ENI, "NetworkInterfaceOwnerId": ACCOUNT, "PrivateIpAddress": "10.0.3.47"}]},
        {"AllocationIds": [allocation]},
    )
    aws.expect("ec2", "describe_network_interfaces", {"NetworkInterfaces": [eni(public_ip="3.3.3.3", instance_id=INSTANCE)]}, {"NetworkInterfaceIds": [ENI]})
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE))

    match = resolve_resource_id(aws.ctx, classify(allocation)).matches[0]

    assert chain(match.chain) == [("Elastic IP", allocation), ("network interface", ENI), ("EC2 instance", INSTANCE)]
    assert (match.account, match.vpc, match.name) == (ACCOUNT, VPC, "web-1")


@pytest.mark.parametrize(
    "ident, method, response, params, kind, summary, vpc",
    [
        (
            "igw-0aaa1111bbbb2222c",
            "describe_internet_gateways",
            {"InternetGateways": [{"InternetGatewayId": "igw-0aaa1111bbbb2222c", "OwnerId": ACCOUNT, "Attachments": [{"VpcId": VPC, "State": "available"}]}]},
            {"InternetGatewayIds": ["igw-0aaa1111bbbb2222c"]},
            "internet gateway",
            [f"attached to {VPC}"],
            VPC,
        ),
        (
            "rtb-0aaa1111bbbb2222c",
            "describe_route_tables",
            {"RouteTables": [{"RouteTableId": "rtb-0aaa1111bbbb2222c", "VpcId": VPC, "OwnerId": ACCOUNT, "Routes": [{"DestinationCidrBlock": "0.0.0.0/0"}, {"DestinationCidrBlock": "10.0.0.0/16"}], "Associations": [{"Main": True}, {"Main": False, "SubnetId": SUBNET}]}]},
            {"RouteTableIds": ["rtb-0aaa1111bbbb2222c"]},
            "route table",
            ["main route table", "2 routes", "1 subnet associated"],
            VPC,
        ),
        (
            "snap-0aaa1111bbbb2222c",
            "describe_snapshots",
            {"Snapshots": [{"SnapshotId": "snap-0aaa1111bbbb2222c", "VolumeSize": 100, "State": "completed", "VolumeId": VOLUME, "OwnerId": ACCOUNT, "Description": "nightly"}]},
            {"SnapshotIds": ["snap-0aaa1111bbbb2222c"]},
            "EBS snapshot",
            ["100 GiB", "completed", f"of {VOLUME}", "nightly"],
            None,
        ),
        (
            "ami-0aaa1111bbbb2222c",
            "describe_images",
            {"Images": [{"ImageId": "ami-0aaa1111bbbb2222c", "Name": "base-2026-11", "Architecture": "arm64", "State": "available", "Public": False, "OwnerId": ACCOUNT}]},
            {"ImageIds": ["ami-0aaa1111bbbb2222c"]},
            "AMI",
            ["base-2026-11", "arm64", "available", "private"],
            None,
        ),
        (
            "vpce-0aaa1111bbbb2222c",
            "describe_vpc_endpoints",
            {"VpcEndpoints": [{"VpcEndpointId": "vpce-0aaa1111bbbb2222c", "VpcId": VPC, "ServiceName": "com.amazonaws.us-east-1.s3", "VpcEndpointType": "Gateway", "State": "available", "OwnerId": ACCOUNT}]},
            {"VpcEndpointIds": ["vpce-0aaa1111bbbb2222c"]},
            "VPC endpoint",
            ["com.amazonaws.us-east-1.s3", "Gateway", "available"],
            VPC,
        ),
        (
            "tgw-0aaa1111bbbb2222c",
            "describe_transit_gateways",
            {"TransitGateways": [{"TransitGatewayId": "tgw-0aaa1111bbbb2222c", "State": "available", "OwnerId": ACCOUNT, "Description": "hub"}]},
            {"TransitGatewayIds": ["tgw-0aaa1111bbbb2222c"]},
            "transit gateway",
            ["available", "hub"],
            None,
        ),
        (
            "acl-0aaa1111bbbb2222c",
            "describe_network_acls",
            {"NetworkAcls": [{"NetworkAclId": "acl-0aaa1111bbbb2222c", "VpcId": VPC, "IsDefault": True, "OwnerId": ACCOUNT, "Entries": [{"RuleNumber": 100}], "Associations": []}]},
            {"NetworkAclIds": ["acl-0aaa1111bbbb2222c"]},
            "network ACL",
            ["default ACL", "1 rule", "0 subnets associated"],
            VPC,
        ),
        (
            "pcx-0aaa1111bbbb2222c",
            "describe_vpc_peering_connections",
            {"VpcPeeringConnections": [{"VpcPeeringConnectionId": "pcx-0aaa1111bbbb2222c", "Status": {"Code": "active"}, "RequesterVpcInfo": {"VpcId": VPC, "OwnerId": ACCOUNT, "CidrBlock": "10.0.0.0/16", "Region": "us-east-1"}, "AccepterVpcInfo": {"VpcId": "vpc-0fff0000fff00000f", "OwnerId": "210987654321", "CidrBlock": "10.9.0.0/16", "Region": "eu-west-1"}}]},
            {"VpcPeeringConnectionIds": ["pcx-0aaa1111bbbb2222c"]},
            "VPC peering connection",
            ["active", f"requester {VPC} 10.0.0.0/16 ({ACCOUNT}, us-east-1)", "accepter vpc-0fff0000fff00000f 10.9.0.0/16 (210987654321, eu-west-1)"],
            VPC,
        ),
    ],
)
def test_table_driven_resource_types(aws, ident, method, response, params, kind, summary, vpc):
    aws.expect("ec2", method, response, params)

    match = resolve_resource_id(aws.ctx, classify(ident)).matches[0]

    assert (match.chain.kind, match.chain.id) == (kind, ident)
    assert match.chain.summary == summary
    assert match.vpc == vpc
    assert match.account == ACCOUNT


def test_resource_id_is_searched_in_every_requested_region(make_aws):
    aws = make_aws(regions=["us-east-1", "eu-west-1"])
    aws.fail("ec2", "describe_subnets", "InvalidSubnetID.NotFound", region="us-east-1")
    aws.expect(
        "ec2",
        "describe_subnets",
        {"Subnets": [{"SubnetId": SUBNET, "VpcId": VPC, "CidrBlock": "10.0.1.0/24", "AvailabilityZone": "eu-west-1a"}]},
        region="eu-west-1",
    )

    report = resolve_resource_id(aws.ctx, classify(SUBNET))

    assert [m.region for m in report.matches] == ["eu-west-1"]


def test_access_denied_everywhere_is_raised(aws):
    aws.fail("ec2", "describe_vpcs", "UnauthorizedOperation")

    with pytest.raises(AccessDenied) as caught:
        resolve_resource_id(aws.ctx, classify(VPC))

    assert caught.value.action == "ec2:DescribeVpcs"
