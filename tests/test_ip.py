import pytest
from builders import (
    ACCOUNT,
    ALB_DNS,
    ENI,
    INSTANCE,
    INSTANCE_B,
    SUBNET,
    VPC,
    address_filter,
    alb,
    eni,
    instance,
    instance_filter,
    queue_alb_chain,
    reservations,
    target_group,
)

from awhat.classify import classify
from awhat.eni import owner_of
from awhat.errors import AccessDenied, RejectedCredentials
from awhat.ip import resolve_ip
from awhat.model import DnsAnswer
from awhat.render import render_text

PRIVATE = "addresses.private-ip-address"
PUBLIC = "association.public-ip"
PUBLIC_SECONDARY = "addresses.association.public-ip"
V6 = "ipv6-addresses.ipv6-address"


def interfaces(*items):
    return {"NetworkInterfaces": list(items)}


def kinds(hop):
    """The chain as a flat list of (kind, id), depth first."""
    out = [(hop.kind, hop.id)]
    for child in hop.children:
        out.extend(kinds(child))
    return out


def test_private_ip_resolves_to_the_instance_that_owns_it(aws):
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(eni(instance_id=INSTANCE)),
        address_filter(PRIVATE, "10.0.3.47"),
    )
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE))

    report = resolve_ip(aws.ctx, classify("10.0.3.47"))

    assert report.found and len(report.matches) == 1
    match = report.matches[0]
    assert kinds(match.chain) == [("network interface", ENI), ("EC2 instance", INSTANCE)]
    assert (match.account, match.region, match.az) == (ACCOUNT, "us-east-1", "us-east-1a")
    assert (match.vpc, match.subnet, match.name) == (VPC, SUBNET, "web-1")
    assert match.chain.children[0].summary == ["web-1", "t3.medium", "running"]

    text = render_text(report)
    assert text.splitlines()[0] == "10.0.3.47 · private IPv4 address"
    assert f"└─ {INSTANCE}  EC2 instance  web-1 · t3.medium · running" in text
    assert f"Account  {ACCOUNT}" in text and f"VPC      {VPC}" in text


def test_public_ip_resolves_through_a_load_balancer_to_its_targets(aws):
    aws.expect("ec2", "describe_network_interfaces", interfaces(), address_filter(PUBLIC, "54.210.1.2"))
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(
            eni(
                private_ip="10.0.1.20",
                public_ip="54.210.1.2",
                description="ELB app/prod-api/50dc6c495c0c9188",
                requester_id="amazon-elb",
            )
        ),
        address_filter(PUBLIC_SECONDARY, "54.210.1.2"),
    )
    queue_alb_chain(aws, by="name")

    report = resolve_ip(aws.ctx, classify("54.210.1.2"))

    match = report.matches[0]
    assert kinds(match.chain) == [
        ("network interface", ENI),
        ("application load balancer", "prod-api"),
        ("target group", "prod-api-tg"),
        ("EC2 instance", INSTANCE),
        ("EC2 instance", INSTANCE_B),
    ]
    group = match.chain.children[0].children[0]
    assert group.summary == ["HTTP:8080", "instance targets", "1 healthy, 1 unhealthy"]
    assert group.children[0].summary == ["api-1", "port 8080", "healthy"]
    assert group.children[1].summary == ["api-2", "port 8080", "unhealthy", "Target.FailedHealthChecks"]
    assert match.name == "prod-api"
    assert "private 10.0.1.20" in match.chain.summary
    assert ALB_DNS in render_text(report)


def test_ip_of_a_nat_gateway(aws):
    nat_id = "nat-0aaa1111bbbb2222c"
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(eni(description=f"Interface for NAT Gateway {nat_id}", interface_type="nat_gateway")),
        address_filter(PRIVATE, "10.0.3.47"),
    )
    aws.expect(
        "ec2",
        "describe_nat_gateways",
        {
            "NatGateways": [
                {
                    "NatGatewayId": nat_id,
                    "State": "available",
                    "ConnectivityType": "public",
                    "VpcId": VPC,
                    "SubnetId": SUBNET,
                    "NatGatewayAddresses": [{"PublicIp": "3.3.3.3", "PrivateIp": "10.0.3.47", "NetworkInterfaceId": ENI}],
                    "Tags": [{"Key": "Name", "Value": "egress-a"}],
                }
            ]
        },
        {"NatGatewayIds": [nat_id]},
    )

    match = resolve_ip(aws.ctx, classify("10.0.3.47")).matches[0]

    nat = match.chain.children[0]
    assert (nat.kind, nat.id) == ("NAT gateway", nat_id)
    assert nat.summary == ["egress-a", "public", "available", "public 3.3.3.3"]
    assert match.name == "egress-a"


def test_ip_of_a_lambda_function(aws):
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(
            eni(
                description="AWS Lambda VPC ENI-resize-images-4f1a2b3c-aaaa-bbbb-cccc-0123456789ab",
                interface_type="lambda",
            )
        ),
        address_filter(PRIVATE, "10.0.3.47"),
    )
    aws.expect(
        "lambda",
        "get_function_configuration",
        {
            "FunctionName": "resize-images",
            "FunctionArn": f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:resize-images",
            "Runtime": "python3.12",
            "State": "Active",
        },
        {"FunctionName": "resize-images"},
    )

    match = resolve_ip(aws.ctx, classify("10.0.3.47")).matches[0]

    function = match.chain.children[0]
    assert (function.kind, function.id) == ("Lambda function", "resize-images")
    assert function.summary == ["python3.12", "Active"]
    assert any("shared" in note for note in match.notes)


def test_ip_of_an_rds_database_is_matched_by_its_endpoint_address(aws):
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(eni(private_ip="10.0.3.47", description="RDSNetworkInterface", requester_id="amazon-rds")),
        address_filter(PRIVATE, "10.0.3.47"),
    )

    def database(name, vpc):
        return {
            "DBInstanceIdentifier": name,
            "DBInstanceClass": "db.r6g.large",
            "Engine": "postgres",
            "EngineVersion": "16.4",
            "DBInstanceStatus": "available",
            "Endpoint": {"Address": f"{name}.abc123.us-east-1.rds.amazonaws.com", "Port": 5432},
            "DBSubnetGroup": {"VpcId": vpc},
        }

    aws.expect(
        "rds",
        "describe_db_instances",
        {"DBInstances": [database("elsewhere", "vpc-0fff0000fff00000f"), database("billing", VPC), database("orders", VPC)]},
        {},
    )
    aws.dns_table["billing.abc123.us-east-1.rds.amazonaws.com"] = DnsAnswer(addresses=["10.0.9.9"])
    aws.dns_table["orders.abc123.us-east-1.rds.amazonaws.com"] = DnsAnswer(addresses=["10.0.3.47"])

    match = resolve_ip(aws.ctx, classify("10.0.3.47")).matches[0]

    database_hop = match.chain.children[0]
    assert (database_hop.kind, database_hop.id) == ("RDS instance", "orders")
    assert database_hop.summary == ["postgres 16.4", "db.r6g.large", "available"]
    # Databases in other VPCs are never resolved.
    assert all("elsewhere" not in query for query in aws.dns_queries)


def test_rds_interface_that_matches_no_endpoint_lists_candidates(aws):
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(eni(description="RDSNetworkInterface", requester_id="amazon-rds")),
        address_filter(PRIVATE, "10.0.3.47"),
    )
    aws.expect(
        "rds",
        "describe_db_instances",
        {"DBInstances": [{"DBInstanceIdentifier": "orders", "DBSubnetGroup": {"VpcId": VPC}, "Endpoint": {"Address": "orders.x.us-east-1.rds.amazonaws.com"}}]},
        {},
    )

    match = resolve_ip(aws.ctx, classify("10.0.3.47")).matches[0]

    assert match.chain.children[0].id == "(not identified)"
    assert any("orders" in note for note in match.notes)


def test_secondary_private_address_is_labelled(aws):
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(eni(private_ip="10.0.3.47", secondary=["10.0.3.99"], instance_id=INSTANCE)),
        address_filter(PRIVATE, "10.0.3.99"),
    )
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE))

    match = resolve_ip(aws.ctx, classify("10.0.3.99")).matches[0]

    assert match.chain.summary == ["in-use", "secondary address", "primary 10.0.3.47"]


def test_ipv6_address_uses_the_ipv6_filter(aws):
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(dict(eni(instance_id=INSTANCE), Ipv6Addresses=[{"Ipv6Address": "2600:1f18:abcd::1"}])),
        address_filter(V6, "2600:1f18:abcd::1"),
    )
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE))

    report = resolve_ip(aws.ctx, classify("2600:1f18:abcd::1"))

    assert report.found
    assert report.matches[0].chain.summary == ["in-use", "private 10.0.3.47"]
    assert report.description == "public IPv6 address"


def test_unattached_interface_says_so(aws):
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(eni(status="available", name="spare")),
        address_filter(PRIVATE, "10.0.3.47"),
    )

    match = resolve_ip(aws.ctx, classify("10.0.3.47")).matches[0]

    assert match.chain.children == []
    assert match.name == "spare"
    assert any("not attached" in note for note in match.notes)


def test_private_ip_not_found_tries_every_filter_then_reports_it(aws):
    for name in (PRIVATE, PUBLIC, PUBLIC_SECONDARY):
        aws.expect("ec2", "describe_network_interfaces", interfaces(), address_filter(name, "10.9.9.9"))

    report = resolve_ip(aws.ctx, classify("10.9.9.9"))

    assert not report.found
    assert "No network interface in this account holds 10.9.9.9 in us-east-1" in report.not_found
    assert "Not found. " in render_text(report)


def test_public_ip_not_on_any_interface_may_be_an_unattached_elastic_ip(aws):
    for name in (PUBLIC, PUBLIC_SECONDARY, PRIVATE):
        aws.expect("ec2", "describe_network_interfaces", interfaces(), address_filter(name, "3.3.3.3"))
    aws.expect(
        "ec2",
        "describe_addresses",
        {"Addresses": [{"PublicIp": "3.3.3.3", "AllocationId": "eipalloc-0aaa1111bbbb2222c", "Domain": "vpc"}]},
        {"Filters": [{"Name": "public-ip", "Values": ["3.3.3.3"]}]},
    )

    match = resolve_ip(aws.ctx, classify("3.3.3.3")).matches[0]

    assert (match.chain.kind, match.chain.id) == ("Elastic IP", "eipalloc-0aaa1111bbbb2222c")
    assert "not associated" in match.chain.summary[0]


def test_public_ip_not_found_anywhere(aws):
    for name in (PUBLIC, PUBLIC_SECONDARY, PRIVATE):
        aws.expect("ec2", "describe_network_interfaces", interfaces(), address_filter(name, "8.8.8.8"))
    aws.expect("ec2", "describe_addresses", {"Addresses": []})

    report = resolve_ip(aws.ctx, classify("8.8.8.8"))

    assert not report.found
    assert "not be an AWS-hosted address" in report.not_found


def test_search_spans_regions_and_survives_one_that_denies_access(make_aws):
    aws = make_aws(regions=["us-east-1", "eu-west-1", "ap-south-1"])
    for name in (PRIVATE, PUBLIC, PUBLIC_SECONDARY):
        aws.expect("ec2", "describe_network_interfaces", interfaces(), address_filter(name, "10.0.3.47"))
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(eni(instance_id=INSTANCE)),
        address_filter(PRIVATE, "10.0.3.47"),
        region="eu-west-1",
    )
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE), region="eu-west-1")
    aws.fail("ec2", "describe_network_interfaces", "UnauthorizedOperation", region="ap-south-1")

    report = resolve_ip(aws.ctx, classify("10.0.3.47"))

    assert [m.region for m in report.matches] == ["eu-west-1"]
    assert report.regions == ["us-east-1", "eu-west-1"]
    assert report.regions_skipped == ["ap-south-1"]
    assert report.notes == ["Skipped ap-south-1: access denied for ec2:DescribeNetworkInterfaces."]


def test_same_private_ip_in_two_regions_is_reported_twice_with_a_warning(make_aws):
    aws = make_aws(regions=["us-east-1", "eu-west-1"])
    for region in ("us-east-1", "eu-west-1"):
        aws.expect(
            "ec2",
            "describe_network_interfaces",
            interfaces(eni(status="available")),
            address_filter(PRIVATE, "10.0.3.47"),
            region=region,
        )

    report = resolve_ip(aws.ctx, classify("10.0.3.47"))

    assert [m.region for m in report.matches] == ["us-east-1", "eu-west-1"]
    assert any("more than one place" in note for note in report.notes)
    assert "Match 1 of 2" in render_text(report)


def test_access_denied_in_the_only_region_is_an_error_naming_the_permission(aws):
    aws.fail("ec2", "describe_network_interfaces", "UnauthorizedOperation")

    with pytest.raises(AccessDenied) as caught:
        resolve_ip(aws.ctx, classify("10.0.3.47"))

    assert caught.value.action == "ec2:DescribeNetworkInterfaces"
    assert "not allowed to call ec2:DescribeNetworkInterfaces in us-east-1" in str(caught.value)


def test_expired_credentials_are_reported_as_rejected(aws):
    aws.fail("ec2", "describe_network_interfaces", "RequestExpired")

    with pytest.raises(RejectedCredentials) as caught:
        resolve_ip(aws.ctx, classify("10.0.3.47"))

    assert "rejected these credentials" in str(caught.value)


def test_access_denied_on_a_follow_up_call_keeps_the_partial_answer(aws):
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(eni(instance_id=INSTANCE)),
        address_filter(PRIVATE, "10.0.3.47"),
    )
    aws.fail("ec2", "describe_instances", "UnauthorizedOperation")

    match = resolve_ip(aws.ctx, classify("10.0.3.47")).matches[0]

    assert kinds(match.chain) == [("network interface", ENI), ("EC2 instance", INSTANCE)]
    assert match.notes == ["Could not look up the EC2 instance: access denied for ec2:DescribeInstances."]


@pytest.mark.parametrize(
    "interface, kind, ident",
    [
        (eni(instance_id=INSTANCE), "instance", INSTANCE),
        (eni(description="ELB net/edge/0123456789abcdef"), "elbv2", "edge"),
        (eni(description="ELB legacy-web"), "elb-classic", "legacy-web"),
        (eni(description="Interface for NAT Gateway nat-0aaa1111bbbb2222c"), "nat", "nat-0aaa1111bbbb2222c"),
        (eni(description="AWS Lambda VPC ENI-fn-4f1a2b3c-aaaa-bbbb-cccc-0123456789ab"), "lambda", "fn"),
        (eni(description="RDSNetworkInterface"), "rds", ""),
        (eni(description="VPC Endpoint Interface vpce-0aaa1111bbbb2222c", interface_type="vpc_endpoint"), "vpc-endpoint", "vpce-0aaa1111bbbb2222c"),
        (eni(description="ElastiCache sessions-0001-001"), "elasticache", "sessions-0001-001"),
        (eni(description="EFS mount target for fs-0aaa1111 (fsmt-0bbb2222)"), "efs", "fs-0aaa1111"),
        (eni(description="arn:aws:ecs:us-east-1:123456789012:attachment/abc"), "ecs", "arn:aws:ecs:us-east-1:123456789012:attachment/abc"),
        (eni(status="available"), "unattached", ""),
        # An ECS task's interface attached to its container instance is still the task's.
        (
            eni(instance_id=INSTANCE, description="arn:aws:ecs:us-east-1:123456789012:attachment/abc"),
            "ecs",
            "arn:aws:ecs:us-east-1:123456789012:attachment/abc",
        ),
        # "ELB ..." written by a person on their own interface is not a load balancer.
        (eni(description="ELB failover address, do not delete", requester_id="", status="available"), "unattached", ""),
        (eni(description="ELB failover address, do not delete", requester_id=""), "other", "ELB failover address, do not delete"),
    ],
)
def test_owner_is_read_from_the_interface(interface, kind, ident):
    owner = owner_of(interface)
    assert (owner.kind, owner.ident) == (kind, ident)


def test_throttling_in_one_region_does_not_lose_a_hit_in_another(make_aws):
    aws = make_aws(regions=["us-east-1", "eu-west-1"])
    aws.expect("ec2", "describe_network_interfaces", interfaces(eni(status="available")), address_filter(PRIVATE, "10.0.3.47"))
    aws.fail("ec2", "describe_network_interfaces", "RequestLimitExceeded", region="eu-west-1")

    report = resolve_ip(aws.ctx, classify("10.0.3.47"))

    assert [m.region for m in report.matches] == ["us-east-1"]
    assert report.notes == ["Skipped eu-west-1: ec2:DescribeNetworkInterfaces was throttled."]


def test_an_unexpected_aws_error_in_one_region_does_not_lose_a_hit_in_another(make_aws):
    aws = make_aws(regions=["us-east-1", "eu-west-1"])
    aws.expect("ec2", "describe_network_interfaces", interfaces(eni(status="available")), address_filter(PRIVATE, "10.0.3.47"))
    aws.fail("ec2", "describe_network_interfaces", "InternalError", "boom", region="eu-west-1")

    report = resolve_ip(aws.ctx, classify("10.0.3.47"))

    assert report.found
    assert report.regions_skipped == ["eu-west-1"]
    assert report.notes == ["Skipped eu-west-1: ec2:DescribeNetworkInterfaces failed (InternalError: boom)."]


def test_not_found_names_only_the_regions_that_were_actually_searched(make_aws):
    aws = make_aws(regions=["us-east-1", "eu-west-1"])
    for name in (PRIVATE, PUBLIC, PUBLIC_SECONDARY):
        aws.expect("ec2", "describe_network_interfaces", interfaces(), address_filter(name, "10.9.9.9"))
    aws.fail("ec2", "describe_network_interfaces", "UnauthorizedOperation", region="eu-west-1")

    report = resolve_ip(aws.ctx, classify("10.9.9.9"))

    assert "holds 10.9.9.9 in us-east-1. It may be in another region" in report.not_found
    assert (report.regions, report.regions_skipped) == (["us-east-1"], ["eu-west-1"])


def test_a_target_group_deleted_mid_walk_does_not_lose_the_load_balancer(aws):
    aws.expect("ec2", "describe_network_interfaces", interfaces(eni(description="ELB app/prod-api/50dc6c495c0c9188")))
    aws.expect("elbv2", "describe_load_balancers", {"LoadBalancers": [alb()]})
    aws.expect("elbv2", "describe_target_groups", {"TargetGroups": [target_group()]})
    aws.fail("elbv2", "describe_target_health", "TargetGroupNotFound")

    match = resolve_ip(aws.ctx, classify("10.0.3.47")).matches[0]

    group = match.chain.children[0].children[0]
    assert group.summary == ["HTTP:8080", "instance targets", "no longer exists"]


def test_interface_of_a_vpc_endpoint(aws):
    endpoint = "vpce-0aaa1111bbbb2222c"
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(eni(description=f"VPC Endpoint Interface {endpoint}", interface_type="vpc_endpoint")),
    )
    aws.expect(
        "ec2",
        "describe_vpc_endpoints",
        {"VpcEndpoints": [{"VpcEndpointId": endpoint, "ServiceName": "com.amazonaws.us-east-1.ssm", "State": "available", "VpcEndpointType": "Interface"}]},
        {"VpcEndpointIds": [endpoint]},
    )

    match = resolve_ip(aws.ctx, classify("10.0.3.47")).matches[0]

    assert kinds(match.chain) == [("network interface", ENI), ("VPC endpoint", endpoint)]
    assert match.chain.children[0].summary == ["com.amazonaws.us-east-1.ssm", "available"]


def test_interface_of_a_classic_load_balancer(aws):
    aws.expect("ec2", "describe_network_interfaces", interfaces(eni(description="ELB legacy-web")))
    aws.expect(
        "elb",
        "describe_load_balancers",
        {"LoadBalancerDescriptions": [{"LoadBalancerName": "legacy-web", "DNSName": "legacy-web-1.us-east-1.elb.amazonaws.com", "Instances": []}]},
        {"LoadBalancerNames": ["legacy-web"]},
    )

    match = resolve_ip(aws.ctx, classify("10.0.3.47")).matches[0]

    assert kinds(match.chain) == [("network interface", ENI), ("classic load balancer", "legacy-web")]
    assert match.subject.id == "legacy-web"


def test_interface_with_an_owner_awhat_does_not_recognise(aws):
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(eni(description="Amazon EKS my-cluster", requester_id="123456789012")),
    )

    match = resolve_ip(aws.ctx, classify("10.0.3.47")).matches[0]

    owner = match.chain.children[0]
    assert (owner.kind, owner.id, owner.summary) == ("unrecognised owner", "Amazon EKS my-cluster", ["requester 123456789012"])
    assert any("does not recognise" in note for note in match.notes)


def test_the_subject_of_an_ip_lookup_is_the_owner_not_the_interface(aws):
    aws.expect("ec2", "describe_network_interfaces", interfaces(eni(instance_id=INSTANCE)))
    aws.expect("ec2", "describe_instances", reservations(instance()))

    report = resolve_ip(aws.ctx, classify("10.0.3.47"))

    assert (report.matches[0].subject.kind, report.matches[0].subject.id) == ("EC2 instance", INSTANCE)
    assert f"→ EC2 instance {INSTANCE} (web-1)" in render_text(report)


def test_an_unexpected_error_on_a_follow_up_call_keeps_what_was_found(aws):
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(eni(instance_id=INSTANCE)),
        address_filter(PRIVATE, "10.0.3.47"),
    )
    aws.fail("ec2", "describe_instances", "InternalError", "boom")

    match = resolve_ip(aws.ctx, classify("10.0.3.47")).matches[0]

    assert kinds(match.chain) == [("network interface", ENI), ("EC2 instance", INSTANCE)]
    assert match.notes == ["Could not look up the EC2 instance: ec2:DescribeInstances failed (InternalError: boom)."]


def test_ecs_task_interface_on_a_container_instance_names_the_host(aws):
    attachment = "arn:aws:ecs:us-east-1:123456789012:attachment/abc"
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        interfaces(eni(instance_id=INSTANCE, description=attachment)),
        address_filter(PRIVATE, "10.0.3.47"),
    )

    match = resolve_ip(aws.ctx, classify("10.0.3.47")).matches[0]

    assert kinds(match.chain) == [("network interface", ENI), ("ECS task attachment", "abc")]
    assert match.chain.children[0].summary == ["awsvpc network mode", "task not identified", f"on {INSTANCE}"]
