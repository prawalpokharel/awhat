import socket

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError, UnauthorizedSSOTokenError
from builders import address_filter, eni
from conftest import FakeAws

from awhat.context import AwsContext, is_not_found, system_dns
from awhat.errors import (
    AccessDenied,
    AwsCallFailed,
    ConnectionProblem,
    MissingCredentials,
    RejectedCredentials,
    UsageError,
)
from awhat.ip import find_interfaces


def client_error(code):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, "DescribeThings")


@pytest.mark.parametrize(
    "code, expected",
    [
        ("InvalidInstanceID.NotFound", True),
        ("InvalidGroup.NotFound", True),
        ("InvalidVpcID.Malformed", True),
        ("ResourceNotFoundException", True),
        ("DBInstanceNotFound", True),
        ("DBClusterNotFoundFault", True),
        ("LoadBalancerNotFound", True),
        ("NoSuchEntity", True),
        ("NoSuchBucket", True),
        ("UnauthorizedOperation", False),
        ("Throttling", False),
    ],
)
def test_not_found_error_codes(code, expected):
    assert is_not_found(client_error(code)) is expected


def test_not_found_only_applies_to_client_errors():
    assert is_not_found(ValueError("nope")) is False


class Raising:
    """A stand-in client whose every call raises the given exception."""

    def __init__(self, exc):
        self._exc = exc

    def can_paginate(self, name):
        return False

    def __getattr__(self, name):
        def call(**kwargs):
            raise self._exc

        return call


def context_raising(exc, **kwargs):
    return AwsContext(regions=["us-east-1"], client_factory=lambda service, region: Raising(exc), **kwargs)


def test_expired_sso_session_tells_the_user_to_log_in_again():
    ctx = context_raising(UnauthorizedSSOTokenError(), profile="work")

    with pytest.raises(MissingCredentials) as caught:
        ctx.call("ec2", "us-east-1", "describe_instances")

    assert "expired" in str(caught.value)
    assert caught.value.hint == "Run `aws sso login --profile work` and try again."


def test_unreachable_endpoint_is_a_connection_problem():
    ctx = context_raising(EndpointConnectionError(endpoint_url="https://ec2.xx-fake-1.amazonaws.com"))

    with pytest.raises(ConnectionProblem) as caught:
        list(ctx.pages("ec2", "xx-fake-1", "describe_instances", "Reservations"))

    assert "Could not reach the AWS ec2 endpoint in xx-fake-1" in str(caught.value)


@pytest.mark.parametrize("code", ["AuthFailure", "ExpiredToken", "InvalidClientTokenId", "RequestExpired"])
def test_rejected_credentials(code):
    ctx = context_raising(client_error(code))

    with pytest.raises(RejectedCredentials) as caught:
        ctx.call("ec2", "us-east-1", "describe_things")

    assert code in str(caught.value) and "us-east-1" in str(caught.value)


@pytest.mark.parametrize(
    "service, expected_action",
    [("ec2", "ec2:DescribeThings"), ("elbv2", "elasticloadbalancing:DescribeThings"), ("route53", "route53:DescribeThings")],
)
def test_access_denied_names_the_iam_action(service, expected_action):
    ctx = context_raising(client_error("AccessDenied"))

    with pytest.raises(AccessDenied) as caught:
        ctx.call(service, "us-east-1", "describe_things")

    assert caught.value.action == expected_action


def test_find_returns_none_for_not_found_and_translates_everything_else():
    assert context_raising(client_error("InvalidVolume.NotFound")).find("ec2", "us-east-1", "describe_volumes") is None
    with pytest.raises(AwsCallFailed) as caught:
        context_raising(client_error("InternalError")).find("ec2", "us-east-1", "describe_volumes")

    assert str(caught.value) == "AWS returned an error in us-east-1: InternalError: x"
    assert caught.value.reason == "ec2:DescribeThings failed (InternalError: x)"


def test_regions_default_to_the_profile_region_then_fail_helpfully():
    assert AwsContext(default_region="eu-west-2").regions() == ["eu-west-2"]
    assert AwsContext(regions=["a", "b", "a"], default_region="eu-west-2").regions() == ["a", "b"]
    with pytest.raises(UsageError) as caught:
        AwsContext().regions()
    assert "--region" in caught.value.hint


def test_each_region_keeps_order_and_separates_failures():
    ctx = AwsContext(regions=["r1", "r2", "r3", "r4"])

    def search(region):
        if region == "r2":
            raise AccessDenied("ec2:DescribeThings", region)
        return None if region == "r3" else f"hit in {region}"

    results, failures = ctx.each_region(search)

    assert results == [("r1", "hit in r1"), ("r4", "hit in r4")]
    assert [f.region for f in failures] == ["r2"]


def test_each_region_lets_missing_credentials_propagate():
    ctx = AwsContext(regions=["r1", "r2"])

    def search(region):
        raise MissingCredentials("No AWS credentials found.")

    with pytest.raises(MissingCredentials):
        ctx.each_region(search)


def test_paginated_results_are_followed_to_the_last_page():
    aws = FakeAws()
    first = {"NetworkInterfaces": [eni("eni-0aaaaaaaaaaaaaaaa")], "NextToken": "page-2"}
    second = {"NetworkInterfaces": [eni("eni-0bbbbbbbbbbbbbbbb")]}
    filters = address_filter("addresses.private-ip-address", "10.0.3.47")
    aws.expect("ec2", "describe_network_interfaces", first, filters)
    aws.expect("ec2", "describe_network_interfaces", second, dict(filters, NextToken="page-2"))

    found = find_interfaces(aws.ctx, "us-east-1", "10.0.3.47", private=True)

    aws.assert_all_used()
    assert [i["NetworkInterfaceId"] for i in found] == ["eni-0aaaaaaaaaaaaaaaa", "eni-0bbbbbbbbbbbbbbbb"]


def test_global_services_always_use_their_single_endpoint():
    seen = []
    ctx = AwsContext(regions=["eu-west-1"], client_factory=lambda service, region: seen.append((service, region)))

    ctx.client("route53", "eu-west-1")
    ctx.client("iam", None)
    ctx.client("ec2", "eu-west-1")

    assert seen == [("route53", "us-east-1"), ("iam", "us-east-1"), ("ec2", "eu-west-1")]


def test_system_dns_collects_addresses_and_the_canonical_name(monkeypatch):
    def fake_getaddrinfo(host, port, **kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "target.example.net.", ("203.0.113.7", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.8", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.7", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    answer = system_dns("www.example.com")

    assert answer.addresses == ["203.0.113.7", "203.0.113.8", "2001:db8::1"]
    assert answer.canonical == "target.example.net"
    assert answer.error is None


def test_system_dns_reports_a_name_that_does_not_resolve(monkeypatch):
    def fake_getaddrinfo(host, port, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "nodename nor servname provided, or not known")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    answer = system_dns("ghost.example.com")

    assert answer.addresses == []
    assert "not known" in answer.error


def test_a_client_that_cannot_be_created_is_a_usage_error():
    import boto3

    session = boto3.Session(aws_access_key_id="testing", aws_secret_access_key="testing")
    ctx = AwsContext(session=session, regions=["us east 1"])

    with pytest.raises(UsageError) as caught:
        ctx.call("ec2", "us east 1", "describe_instances")

    assert "us east 1" in str(caught.value)


def test_throttling_is_a_recoverable_region_error():
    from awhat.errors import AwsCallFailed

    ctx = context_raising(client_error("RequestLimitExceeded"))

    with pytest.raises(AwsCallFailed) as caught:
        ctx.call("ec2", "eu-west-1", "describe_things")

    assert caught.value.reason == "ec2:DescribeThings was throttled"
    assert "eu-west-1" in str(caught.value)


def test_each_region_turns_any_aws_error_into_a_failure():
    ctx = AwsContext(regions=["r1", "r2"])

    def search(region):
        if region == "r2":
            raise client_error("InternalError")
        return "hit"

    results, failures = ctx.each_region(search)

    assert results == [("r1", "hit")]
    assert [(f.region, f.reason) for f in failures] == [("r2", "InternalError: x")]


def test_region_is_never_shown_as_none():
    ctx = context_raising(client_error("ExpiredToken"))

    with pytest.raises(RejectedCredentials) as caught:
        ctx.call("s3", None, "get_bucket_location")

    assert "None" not in str(caught.value) and "us-east-1" in str(caught.value)


def test_caller_identity_is_fetched_once_and_failure_is_tolerated():
    aws = FakeAws()
    aws.caller()

    assert aws.ctx.caller()["account"] == "123456789012"
    assert aws.ctx.caller()["account"] == "123456789012"  # cached: only one response was queued
    aws.assert_all_used()

    assert context_raising(client_error("AccessDenied")).caller() is None
