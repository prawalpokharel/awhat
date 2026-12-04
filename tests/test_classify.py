import pytest

from awhat.classify import ARN, HOSTNAME, IPV4, IPV6, RESOURCE_ID, UNKNOWN, classify, parse_arn


@pytest.mark.parametrize(
    "text, kind, value",
    [
        ("10.0.3.47", IPV4, "10.0.3.47"),
        ("  54.210.1.2 ", IPV4, "54.210.1.2"),
        ("54.210.1.2:443", IPV4, "54.210.1.2"),
        ("10.0.3.47/32", IPV4, "10.0.3.47"),
        ("2600:1f18:abcd::1", IPV6, "2600:1f18:abcd::1"),
        ("[2600:1f18:abcd::1]:443", IPV6, "2600:1f18:abcd::1"),
        ("api.example.com", HOSTNAME, "api.example.com"),
        ("API.Example.COM.", HOSTNAME, "api.example.com"),
        ("https://api.example.com:8443/v1/users?x=1", HOSTNAME, "api.example.com"),
        ("api.example.com:443", HOSTNAME, "api.example.com"),
        ("api.example.com/health", HOSTNAME, "api.example.com"),
        ("ip-10-0-3-47.ec2.internal", HOSTNAME, "ip-10-0-3-47.ec2.internal"),
        ("_dmarc.example.com", HOSTNAME, "_dmarc.example.com"),
        ("http://10.0.3.47:8080/health", IPV4, "10.0.3.47"),
        ("https://[2600:1f18:abcd::1]:443/x", IPV6, "2600:1f18:abcd::1"),
        ("10.0.3.47/health", IPV4, "10.0.3.47"),
        ("i-0123456789abcdef0", RESOURCE_ID, "i-0123456789abcdef0"),
        ("I-0123456789ABCDEF0", RESOURCE_ID, "i-0123456789abcdef0"),
        ("i-1a2b3c4d", RESOURCE_ID, "i-1a2b3c4d"),
        ("sg-0123456789abcdef0", RESOURCE_ID, "sg-0123456789abcdef0"),
        ("eni-0a1b2c3d4e5f67890", RESOURCE_ID, "eni-0a1b2c3d4e5f67890"),
        ("vpc-0aaa1111bbbb2222c", RESOURCE_ID, "vpc-0aaa1111bbbb2222c"),
        ("vpce-0aaa1111bbbb2222c", RESOURCE_ID, "vpce-0aaa1111bbbb2222c"),
        ("subnet-0aaa1111bbbb2222c", RESOURCE_ID, "subnet-0aaa1111bbbb2222c"),
        ("vol-0aaa1111bbbb2222c", RESOURCE_ID, "vol-0aaa1111bbbb2222c"),
        ("eipalloc-0aaa1111bbbb2222c", RESOURCE_ID, "eipalloc-0aaa1111bbbb2222c"),
        ("arn:aws:lambda:us-east-1:123456789012:function:resize", ARN, "arn:aws:lambda:us-east-1:123456789012:function:resize"),
        ("arn:aws:s3:::my-bucket", ARN, "arn:aws:s3:::my-bucket"),
        ("arn:aws:iam::123456789012:role/service/deploy", ARN, "arn:aws:iam::123456789012:role/service/deploy"),
        ("arn:aws-us-gov:ec2:us-gov-west-1:123456789012:instance/i-0123456789abcdef0", ARN, None),
    ],
)
def test_classifies_supported_inputs(text, kind, value):
    target = classify(text)
    assert target.kind == kind
    assert target.problem is None
    if value is not None:
        assert target.value == value


@pytest.mark.parametrize(
    "text, fragment",
    [
        ("", "Could not tell"),
        ("localhost", "Could not tell"),
        ("10.0.0.300", "Could not tell"),
        ("arn:aws", "not a complete ARN"),
        ("arn:aws:ec2:us-east-1", "not a complete ARN"),
        ("10.0.0.0/16", "CIDR block"),
        ("xyz-0123456789abcdef0", "does not know resource IDs starting with 'xyz-'"),
        ("tgw-attach-0123456789abcdef0", "does not know resource IDs starting with 'tgw-attach-'"),
        ("i-0123456789abcde", "should be 8 or 17 hex characters"),
        ("i-123", "'i-' is the prefix for EC2 instance IDs"),
        ("i-0123456789abcdefg", "should be 8 or 17 hex characters"),
        ("sg-web", "'sg-' is the prefix for security group IDs"),
        ("prod-api", "Looking things up by name is not supported"),
        ("has spaces.example.com", "Could not tell"),
    ],
)
def test_explains_unusable_inputs(text, fragment):
    target = classify(text)
    assert target.kind == UNKNOWN
    assert fragment in target.problem


@pytest.mark.parametrize(
    "address, description, private",
    [
        ("10.0.3.47", "private IPv4 address", True),
        ("172.31.9.9", "private IPv4 address", True),
        ("100.64.12.5", "private IPv4 address", True),  # EKS pod networking range
        ("54.210.1.2", "public IPv4 address", False),
        ("fd00::1", "private IPv6 address", True),
        ("2600:1f18:abcd::1", "public IPv6 address", False),
    ],
)
def test_tells_private_from_public_addresses(address, description, private):
    target = classify(address)
    assert target.description == description
    assert target.is_private_ip is private


def test_resource_id_remembers_its_prefix_and_label():
    target = classify("nat-0aaa1111bbbb2222c")
    assert target.prefix == "nat"
    assert target.description == "NAT gateway ID"


@pytest.mark.parametrize(
    "arn, service, region, account, rtype, rid",
    [
        ("arn:aws:ec2:eu-west-1:123456789012:instance/i-0123456789abcdef0", "ec2", "eu-west-1", "123456789012", "instance", "i-0123456789abcdef0"),
        ("arn:aws:lambda:us-east-1:123456789012:function:resize:prod", "lambda", "us-east-1", "123456789012", "function", "resize:prod"),
        ("arn:aws:rds:us-east-1:123456789012:db:orders", "rds", "us-east-1", "123456789012", "db", "orders"),
        ("arn:aws:s3:::my-bucket", "s3", "", "", "", "my-bucket"),
        ("arn:aws:iam::123456789012:role/service/deploy", "iam", "", "123456789012", "role", "service/deploy"),
        (
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/prod-api/50dc6c495c0c9188",
            "elasticloadbalancing",
            "us-east-1",
            "123456789012",
            "loadbalancer",
            "app/prod-api/50dc6c495c0c9188",
        ),
    ],
)
def test_parses_arns(arn, service, region, account, rtype, rid):
    parsed = parse_arn(arn)
    assert (parsed.service, parsed.region, parsed.account) == (service, region, account)
    assert parsed.resource_type == rtype
    assert parsed.resource_id == rid


def test_rejects_things_that_are_not_arns():
    assert parse_arn("arn:aws:ec2") is None
    assert parse_arn("not-an-arn") is None
