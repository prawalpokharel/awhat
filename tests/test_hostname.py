import pytest
from builders import (
    ACCOUNT,
    ALB_DNS,
    ENI,
    INSTANCE,
    INSTANCE_B,
    VPC,
    WHEN,
    address_filter,
    alias_record,
    eni,
    hosted_zone,
    instance,
    instance_filter,
    queue_alb_chain,
    record_query,
    records,
    reservations,
    value_record,
    zones,
)
from conftest import FakeAws

from awhat.classify import classify
from awhat.errors import AccessDenied, RejectedCredentials
from awhat.hostname import identify_endpoint, resolve_hostname
from awhat.render import render_text

ZONE = "Z0123456789ABCDEFGHIJ"
PRIVATE_ZONE = "Z0PRIVATE0000000000AB"
CHILD_ZONE = "Z0CHILD000000000000AB"
PRIVATE = "addresses.private-ip-address"
PUBLIC = "association.public-ip"
PUBLIC_SECONDARY = "addresses.association.public-ip"


def chain(hop):
    out = [(hop.kind, hop.id)]
    for child in hop.children:
        out.extend(chain(child))
    return out


def resolve(aws, host):
    return resolve_hostname(aws.ctx, classify(host))


def test_route53_alias_to_a_load_balancer_walks_all_the_way_to_the_targets(aws):
    aws.dns("api.example.com", "54.210.1.2", "54.210.1.3")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone("unrelated.org.", "Z0OTHER000000000000AB"), hosted_zone()), {})
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(
            alias_record("api.example.com.", f"dualstack.{ALB_DNS}."),
            value_record("api.example.com.", "TXT", '"v=spf1 -all"'),
            value_record("app.example.com.", "A", "10.9.9.9"),
        ),
        record_query(ZONE, "api.example.com."),
    )
    queue_alb_chain(aws, by="dns")

    report = resolve(aws, "https://api.example.com/v1/health")

    assert report.found and len(report.matches) == 1
    match = report.matches[0]
    assert chain(match.chain) == [
        ("Route 53 record", "api.example.com"),
        ("application load balancer", "prod-api"),
        ("target group", "prod-api-tg"),
        ("EC2 instance", INSTANCE),
        ("EC2 instance", INSTANCE_B),
    ]
    assert match.chain.summary == ["A alias", "zone example.com", "public zone"]
    assert (match.account, match.region, match.vpc, match.name) == (ACCOUNT, "us-east-1", VPC, "prod-api")
    assert report.regions == ["us-east-1"]

    text = render_text(report)
    assert "DNS      54.210.1.2, 54.210.1.3" in text
    assert "└─ prod-api  application load balancer  internet-facing · active" in text


def test_route53_a_record_follows_each_address_to_its_owner(aws):
    aws.dns("db.example.com", "10.0.3.47")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(value_record("db.example.com.", "A", "10.0.3.47")),
        record_query(ZONE, "db.example.com."),
    )
    aws.expect("ec2", "describe_network_interfaces", {"NetworkInterfaces": [eni(instance_id=INSTANCE)]}, address_filter(PRIVATE, "10.0.3.47"))
    aws.expect("ec2", "describe_instances", reservations(instance(name="db-1")), instance_filter(INSTANCE))

    match = resolve(aws, "db.example.com").matches[0]

    assert chain(match.chain) == [
        ("Route 53 record", "db.example.com"),
        ("network interface", ENI),
        ("EC2 instance", INSTANCE),
    ]
    assert (match.account, match.vpc, match.name) == (ACCOUNT, VPC, "db-1")


def test_route53_record_is_still_reported_when_its_address_is_not_in_the_account(aws):
    aws.dns("ext.example.com", "10.9.9.9")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect("route53", "list_resource_record_sets", records(value_record("ext.example.com.", "A", "10.9.9.9")))
    for name in (PRIVATE, PUBLIC, PUBLIC_SECONDARY):
        aws.expect("ec2", "describe_network_interfaces", {"NetworkInterfaces": []}, address_filter(name, "10.9.9.9"))

    report = resolve(aws, "ext.example.com")

    assert report.found
    assert chain(report.matches[0].chain) == [("Route 53 record", "ext.example.com"), ("IP address", "10.9.9.9")]
    assert report.matches[0].chain.children[0].summary == ["no network interface in us-east-1"]


def test_cname_record_to_cloudfront_lists_the_origins(aws):
    aws.dns("cdn.example.com", "13.32.1.1", canonical="d111111abcdef8.cloudfront.net")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(value_record("cdn.example.com.", "CNAME", "d111111abcdef8.cloudfront.net")),
        record_query(ZONE, "cdn.example.com."),
    )
    aws.expect("cloudfront", "list_distributions", cloudfront_list(), {})

    match = resolve(aws, "cdn.example.com").matches[0]

    assert chain(match.chain) == [
        ("Route 53 record", "cdn.example.com"),
        ("CloudFront distribution", "E2QWRUHAPOMQZL"),
        ("origin", "assets-bucket.s3.amazonaws.com"),
    ]
    assert match.chain.children[0].summary == ["Deployed", "cdn.example.com"]
    assert (match.account, match.region, match.name) == (ACCOUNT, "global", "static assets")


def cloudfront_list():
    behaviour = {
        "TargetOriginId": "s3",
        "ViewerProtocolPolicy": "redirect-to-https",
    }
    return {
        "DistributionList": {
            "Marker": "",
            "MaxItems": 100,
            "IsTruncated": False,
            "Quantity": 1,
            "Items": [
                {
                    "Id": "E2QWRUHAPOMQZL",
                    "ARN": f"arn:aws:cloudfront::{ACCOUNT}:distribution/E2QWRUHAPOMQZL",
                    "Status": "Deployed",
                    "LastModifiedTime": WHEN,
                    "DomainName": "d111111abcdef8.cloudfront.net",
                    "Aliases": {"Quantity": 1, "Items": ["cdn.example.com"]},
                    "Origins": {
                        "Quantity": 1,
                        "Items": [{"Id": "s3", "DomainName": "assets-bucket.s3.amazonaws.com"}],
                    },
                    "DefaultCacheBehavior": behaviour,
                    "CacheBehaviors": {"Quantity": 0},
                    "CustomErrorResponses": {"Quantity": 0},
                    "Comment": "static assets",
                    "PriceClass": "PriceClass_100",
                    "Enabled": True,
                    "ViewerCertificate": {},
                    "Restrictions": {"GeoRestriction": {"RestrictionType": "none", "Quantity": 0}},
                    "WebACLId": "",
                    "HttpVersion": "http2",
                    "IsIPV6Enabled": True,
                    "Staging": False,
                }
            ],
        }
    }


def test_wildcard_record_is_used_when_there_is_no_exact_record(aws):
    aws.dns("foo.apps.example.com", "54.210.1.2")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(value_record("zzz.example.com.", "A", "10.1.1.1")),
        record_query(ZONE, "foo.apps.example.com."),
    )
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(alias_record("\\052.apps.example.com.", f"{ALB_DNS}.")),
        record_query(ZONE, "\\052.apps.example.com."),
    )
    queue_alb_chain(aws, by="dns")

    match = resolve(aws, "foo.apps.example.com").matches[0]

    assert match.chain.id == "*.apps.example.com"
    assert match.chain.children[0].id == "prod-api"


def test_alias_to_another_record_in_the_zone_is_followed(aws):
    aws.dns("www.example.com", "54.210.1.2")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(alias_record("www.example.com.", "api.example.com.")),
        record_query(ZONE, "www.example.com."),
    )
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(alias_record("api.example.com.", f"{ALB_DNS}.")),
        record_query(ZONE, "api.example.com."),
    )
    queue_alb_chain(aws, by="dns")

    match = resolve(aws, "www.example.com").matches[0]

    assert chain(match.chain)[:3] == [
        ("Route 53 record", "www.example.com"),
        ("Route 53 record", "api.example.com"),
        ("application load balancer", "prod-api"),
    ]
    assert match.name == "prod-api"


def test_split_horizon_public_and_private_zones_give_two_matches(aws):
    aws.dns("api.example.com", "54.210.1.2")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone(), hosted_zone(zone_id=PRIVATE_ZONE, private=True)))
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(value_record("api.example.com.", "CNAME", "partner.example.net")),
        record_query(ZONE, "api.example.com."),
    )
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(value_record("api.example.com.", "CNAME", "internal.example.net")),
        record_query(PRIVATE_ZONE, "api.example.com."),
    )

    report = resolve(aws, "api.example.com")

    assert [m.chain.summary[2] for m in report.matches] == ["public zone", "private zone"]
    assert report.matches[0].chain.children[0].summary == ["outside this account's Route 53 zones"]
    assert "Match 1 of 2" in render_text(report)


def test_weighted_records_show_their_routing_policy(aws):
    aws.dns("api.example.com", "54.210.1.2")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    blue = dict(value_record("api.example.com.", "CNAME", "blue.example.net"), SetIdentifier="blue", Weight=90)
    green = dict(value_record("api.example.com.", "CNAME", "green.example.net"), SetIdentifier="green", Weight=10)
    aws.expect("route53", "list_resource_record_sets", records(blue, green))

    report = resolve(aws, "api.example.com")

    assert [m.chain.summary[-1] for m in report.matches] == ["weighted 90 'blue'", "weighted 10 'green'"]


def test_load_balancer_hostname_is_recognised_without_touching_route53(aws):
    aws.dns(ALB_DNS, "54.210.1.2")
    queue_alb_chain(aws, by="dns")

    report = resolve(aws, ALB_DNS)

    assert report.description == "hostname (load balancer DNS name)"
    assert report.matches[0].chain.id == "prod-api"


def test_load_balancer_hostname_from_another_account(aws):
    aws.expect("elbv2", "describe_load_balancers", {"LoadBalancers": []}, {})
    aws.expect("elb", "describe_load_balancers", {"LoadBalancerDescriptions": []}, {})

    report = resolve(aws, "someone-else-1.us-east-1.elb.amazonaws.com")

    assert report.matches[0].chain.summary == ["not in this account"]
    assert "another account" in report.matches[0].notes[0]
    assert report.status == "not_in_account" and not report.found


def test_classic_load_balancer_hostname(aws):
    dns_name = "legacy-web-123.us-east-1.elb.amazonaws.com"
    aws.expect("elbv2", "describe_load_balancers", {"LoadBalancers": []}, {})
    aws.expect(
        "elb",
        "describe_load_balancers",
        {"LoadBalancerDescriptions": [{"LoadBalancerName": "legacy-web", "DNSName": dns_name, "VPCId": VPC, "Instances": []}]},
        {},
    )

    match = resolve(aws, dns_name).matches[0]

    assert (match.chain.kind, match.chain.id) == ("classic load balancer", "legacy-web")
    assert match.notes == ["This load balancer has no registered instances."]


def test_rds_endpoint_hostname(aws):
    aws.expect(
        "rds",
        "describe_db_instances",
        {"DBInstances": [{"DBInstanceIdentifier": "orders", "Engine": "mysql", "DBInstanceStatus": "available", "DBInstanceArn": f"arn:aws:rds:eu-west-1:{ACCOUNT}:db:orders", "DBSubnetGroup": {"VpcId": VPC}, "Endpoint": {"Address": "orders.c9akciq32rpu.eu-west-1.rds.amazonaws.com", "Port": 3306}}]},
        {"DBInstanceIdentifier": "orders"},
        region="eu-west-1",
    )

    report = resolve(aws, "orders.c9akciq32rpu.eu-west-1.rds.amazonaws.com")

    match = report.matches[0]
    assert (match.chain.kind, match.chain.id) == ("RDS instance", "orders")
    assert (match.account, match.region, match.vpc) == (ACCOUNT, "eu-west-1", VPC)
    assert report.regions == ["eu-west-1"]


def test_ec2_public_dns_name_carries_its_own_address_and_region(aws):
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        {"NetworkInterfaces": [eni(public_ip="54.210.1.2", instance_id=INSTANCE)]},
        address_filter(PUBLIC, "54.210.1.2"),
        region="us-west-2",
    )
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE), region="us-west-2")

    report = resolve(aws, "ec2-54-210-1-2.us-west-2.compute.amazonaws.com")

    assert chain(report.matches[0].chain) == [("network interface", ENI), ("EC2 instance", INSTANCE)]
    assert report.matches[0].region == "us-west-2"


def test_ec2_dns_name_for_an_address_nobody_owns_is_not_found(aws):
    for name in (PRIVATE, PUBLIC, PUBLIC_SECONDARY):
        aws.expect("ec2", "describe_network_interfaces", {"NetworkInterfaces": []}, address_filter(name, "10.0.3.47"))

    report = resolve(aws, "ip-10-0-3-47.ec2.internal")

    assert not report.found
    assert "ip-10-0-3-47.ec2.internal points at 10.0.3.47, but no network interface" in report.not_found


def test_without_a_route53_record_public_dns_addresses_are_traced(aws):
    aws.dns("legacy.example.com", "10.0.3.47")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone("unrelated.org.")))
    aws.expect("ec2", "describe_network_interfaces", {"NetworkInterfaces": [eni(instance_id=INSTANCE)]}, address_filter(PRIVATE, "10.0.3.47"))
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE))

    match = resolve(aws, "legacy.example.com").matches[0]

    assert chain(match.chain) == [("DNS name", "legacy.example.com"), ("network interface", ENI), ("EC2 instance", INSTANCE)]
    assert match.chain.summary == ["no Route 53 record in this account"]
    assert match.vpc == VPC


def test_without_a_route53_record_a_cname_to_a_load_balancer_is_followed(aws):
    aws.dns("shop.example.com", "54.210.1.2", canonical=ALB_DNS)
    aws.expect("route53", "list_hosted_zones", zones())
    queue_alb_chain(aws, by="dns")

    match = resolve(aws, "shop.example.com").matches[0]

    assert match.chain.summary == ["no Route 53 record in this account", f"CNAME to {ALB_DNS}"]
    assert match.chain.children[0].id == "prod-api"


def test_hostname_that_resolves_to_an_address_outside_the_account_is_not_found(aws):
    aws.dns("example.org", "93.184.216.34")
    aws.expect("route53", "list_hosted_zones", zones())
    for name in (PUBLIC, PUBLIC_SECONDARY, PRIVATE):
        aws.expect("ec2", "describe_network_interfaces", {"NetworkInterfaces": []}, address_filter(name, "93.184.216.34"))
    aws.expect("ec2", "describe_addresses", {"Addresses": []})

    report = resolve(aws, "example.org")

    assert not report.found
    assert "example.org points at 93.184.216.34, but no network interface" in report.not_found


def test_hostname_that_does_not_resolve_and_has_no_record(aws):
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect("route53", "list_resource_record_sets", records(), record_query(ZONE, "ghost.example.com."))
    aws.expect("route53", "list_resource_record_sets", records(), record_query(ZONE, "\\052.example.com."))

    report = resolve(aws, "ghost.example.com")

    assert not report.found
    assert "does not resolve from this machine" in report.not_found
    assert "DNS      does not resolve" in render_text(report)


def test_route53_access_denied_falls_back_to_dns_with_a_note(aws):
    aws.dns("api.example.com", "10.0.3.47")
    aws.fail("route53", "list_hosted_zones", "AccessDenied")
    aws.expect("ec2", "describe_network_interfaces", {"NetworkInterfaces": [eni(instance_id=INSTANCE)]})
    aws.expect("ec2", "describe_instances", reservations(instance()))

    report = resolve(aws, "api.example.com")

    assert report.found
    assert report.notes == ["Route 53 was not searched: access denied for route53:ListHostedZones."]


def test_addresses_are_not_traced_when_no_region_is_configured():
    aws = FakeAws(regions=[])
    aws.dns("db.example.com", "10.0.3.47")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect("route53", "list_resource_record_sets", records(value_record("db.example.com.", "A", "10.0.3.47")))

    report = resolve(aws, "db.example.com")

    aws.assert_all_used()
    assert report.matches[0].chain.children[0].summary == ["not traced: no region"]
    assert any("no region is configured" in note for note in report.notes)


@pytest.mark.parametrize(
    "name, kind, region, ident",
    [
        ("prod-api-1234567890.us-east-1.elb.amazonaws.com", "elb", "us-east-1", ""),
        ("dualstack.prod-api-1234567890.us-east-1.elb.amazonaws.com.", "elb", "us-east-1", ""),
        ("internal-prod-api-1234567890.eu-central-1.elb.amazonaws.com", "elb", "eu-central-1", ""),
        ("edge-0123456789abcdef.elb.ap-southeast-2.amazonaws.com", "elb", "ap-southeast-2", ""),
        ("d111111abcdef8.cloudfront.net", "cloudfront", None, "d111111abcdef8"),
        ("orders.c9akciq32rpu.us-east-1.rds.amazonaws.com", "rds-instance", "us-east-1", "orders"),
        ("orders.cluster-c9akciq32rpu.us-east-1.rds.amazonaws.com", "rds-cluster", "us-east-1", "orders"),
        ("orders.cluster-ro-c9akciq32rpu.us-east-1.rds.amazonaws.com", "rds-cluster", "us-east-1", "orders"),
        ("pool.proxy-c9akciq32rpu.us-east-1.rds.amazonaws.com", "rds-proxy", "us-east-1", "pool"),
        ("ec2-54-210-1-2.compute-1.amazonaws.com", "ec2-public-dns", "us-east-1", "54.210.1.2"),
        ("ec2-54-210-1-2.us-west-2.compute.amazonaws.com", "ec2-public-dns", "us-west-2", "54.210.1.2"),
        ("ip-10-0-3-47.ec2.internal", "ec2-private-dns", "us-east-1", "10.0.3.47"),
        ("ip-10-0-3-47.eu-west-1.compute.internal", "ec2-private-dns", "eu-west-1", "10.0.3.47"),
        ("abc123def4.execute-api.us-east-1.amazonaws.com", "api-gateway", "us-east-1", "abc123def4"),
        ("s3-website-us-east-1.amazonaws.com", "s3-website", "us-east-1", ""),
        ("s3-website.eu-central-1.amazonaws.com", "s3-website", "eu-central-1", ""),
        ("my-bucket.s3-website-us-east-1.amazonaws.com", "s3-website", "us-east-1", "my-bucket"),
        ("www.example.com.s3-website.eu-central-1.amazonaws.com", "s3-website", "eu-central-1", "www.example.com"),
        ("reports.cluster-custom-c9akciq32rpu.us-east-1.rds.amazonaws.com", "rds-custom-endpoint", "us-east-1", "reports"),
        ("i-0123456789abcdef0.us-west-2.compute.internal", "ec2-resource-dns", "us-west-2", "i-0123456789abcdef0"),
        ("i-0123456789abcdef0.ec2.internal", "ec2-resource-dns", "us-east-1", "i-0123456789abcdef0"),
        ("my-env.eba-abc123.us-east-1.elasticbeanstalk.com", "elastic-beanstalk", None, ""),
    ],
)
def test_aws_issued_hostnames_are_recognised_by_shape(name, kind, region, ident):
    endpoint = identify_endpoint(name)
    assert endpoint is not None
    assert (endpoint.kind, endpoint.region, endpoint.ident) == (kind, region, ident)


@pytest.mark.parametrize("name", ["api.example.com", "elb.amazonaws.com", "ec2-999-1-1-1.compute-1.amazonaws.com", "example.rds.amazonaws.com"])
def test_ordinary_hostnames_are_not_mistaken_for_aws_endpoints(name):
    assert identify_endpoint(name) is None


def test_a_and_aaaa_aliases_to_one_load_balancer_both_show_it_and_look_it_up_once(aws):
    aws.dns("api.example.com", "54.210.1.2")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(
            alias_record("api.example.com.", f"dualstack.{ALB_DNS}.", "A"),
            alias_record("api.example.com.", f"dualstack.{ALB_DNS}.", "AAAA"),
        ),
    )
    queue_alb_chain(aws, by="dns")

    report = resolve(aws, "api.example.com")

    assert [m.chain.summary[0] for m in report.matches] == ["A alias", "AAAA alias"]
    assert [m.chain.children[0].id for m in report.matches] == ["prod-api", "prod-api"]
    assert [m.subject.id for m in report.matches] == ["prod-api", "prod-api"]


def test_a_wildcard_is_not_used_when_the_exact_name_has_other_records(aws):
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(value_record("mail.example.com.", "MX", "10 mx.example.net.")),
        record_query(ZONE, "mail.example.com."),
    )

    report = resolve(aws, "mail.example.com")

    assert not report.found
    assert report.not_found.startswith("No Route 53 hosted zone in this account has a record for mail.example.com")


def test_address_lookup_denied_everywhere_is_an_error_not_a_miss(aws):
    aws.dns("db.example.org", "10.0.3.47")
    aws.expect("route53", "list_hosted_zones", zones())
    aws.fail("ec2", "describe_network_interfaces", "UnauthorizedOperation")

    with pytest.raises(AccessDenied) as caught:
        resolve(aws, "db.example.org")

    assert caught.value.action == "ec2:DescribeNetworkInterfaces"


def test_route53_record_survives_when_its_address_cannot_be_traced(aws):
    aws.dns("db.example.com", "10.0.3.47")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect("route53", "list_resource_record_sets", records(value_record("db.example.com.", "A", "10.0.3.47")))
    aws.fail("ec2", "describe_network_interfaces", "UnauthorizedOperation")

    report = resolve(aws, "db.example.com")

    assert report.found
    assert report.matches[0].chain.children[0].summary == ["not traced"]
    assert report.notes == ["Skipped us-east-1: access denied for ec2:DescribeNetworkInterfaces."]
    assert (report.regions, report.regions_skipped) == (["global"], ["us-east-1"])


def test_load_balancer_hostname_lookup_denied_is_an_error(aws):
    aws.fail("elbv2", "describe_load_balancers", "AccessDenied")

    with pytest.raises(AccessDenied) as caught:
        resolve(aws, ALB_DNS)

    assert caught.value.action == "elasticloadbalancing:DescribeLoadBalancers"


def test_load_balancer_lookup_denied_behind_a_record_keeps_the_record(aws):
    aws.dns("api.example.com", "54.210.1.2")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect("route53", "list_resource_record_sets", records(alias_record("api.example.com.", f"{ALB_DNS}.")))
    aws.fail("elbv2", "describe_load_balancers", "AccessDenied")

    report = resolve(aws, "api.example.com")

    assert report.found
    assert report.matches[0].notes == [
        f"Could not look up {ALB_DNS}: access denied for elasticloadbalancing:DescribeLoadBalancers."
    ]


def test_rds_cluster_endpoint_hostname(aws):
    aws.expect(
        "rds",
        "describe_db_clusters",
        {"DBClusters": [{"DBClusterIdentifier": "orders", "Engine": "aurora-postgresql", "Status": "available", "DBClusterArn": f"arn:aws:rds:us-east-1:{ACCOUNT}:cluster:orders", "Endpoint": "orders.cluster-c9akciq32rpu.us-east-1.rds.amazonaws.com", "ReaderEndpoint": "orders.cluster-ro-c9akciq32rpu.us-east-1.rds.amazonaws.com", "DBClusterMembers": [{"DBInstanceIdentifier": "orders-1", "IsClusterWriter": True}]}]},
        {"DBClusterIdentifier": "orders"},
    )

    match = resolve(aws, "orders.cluster-ro-c9akciq32rpu.us-east-1.rds.amazonaws.com").matches[0]

    assert chain(match.chain) == [("RDS cluster", "orders"), ("RDS instance", "orders-1")]
    assert match.account == ACCOUNT


def test_ec2_resource_name_hostname_looks_up_the_instance(aws):
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE), region="us-west-2")

    report = resolve(aws, f"{INSTANCE}.us-west-2.compute.internal")

    assert report.found and report.matches[0].chain.id == INSTANCE
    assert report.regions == ["us-west-2"]


def test_endpoints_awhat_cannot_look_up_are_reported_as_not_looked_up(aws):
    report = resolve(aws, "abc123def4.execute-api.us-east-1.amazonaws.com")

    assert report.status == "not_looked_up" and not report.found
    assert report.matches[0].chain.kind == "API Gateway endpoint"
    assert "no lookup for this kind of endpoint" in report.matches[0].notes[0]


def test_aaaa_record_values_are_normalised_before_the_lookup(aws):
    aws.dns("v6.example.com", "2600:1f18:abcd::1")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(value_record("v6.example.com.", "AAAA", "2600:1F18:ABCD:0000:0000:0000:0000:0001")),
    )
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        {"NetworkInterfaces": [eni(status="available")]},
        address_filter("ipv6-addresses.ipv6-address", "2600:1f18:abcd::1"),
    )

    assert resolve(aws, "v6.example.com").found


# ------------------------------------------- names that belong to another account


def test_rds_hostname_from_another_account_is_not_answered_with_a_same_named_local_database(aws):
    aws.expect(
        "rds",
        "describe_db_instances",
        {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "database-1",
                    "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT}:db:database-1",
                    "Endpoint": {"Address": "database-1.cabcmyaccount.us-east-1.rds.amazonaws.com", "Port": 5432},
                }
            ]
        },
        {"DBInstanceIdentifier": "database-1"},
    )

    report = resolve(aws, "database-1.cxyzotheracct.us-east-1.rds.amazonaws.com")

    assert report.status == "not_in_account"
    assert report.matches[0].chain.summary == ["not in this account"]
    assert report.matches[0].account is None


def test_rds_cluster_hostname_from_another_account_is_not_answered_with_a_same_named_local_cluster(aws):
    aws.expect(
        "rds",
        "describe_db_clusters",
        {
            "DBClusters": [
                {
                    "DBClusterIdentifier": "prod",
                    "DBClusterArn": f"arn:aws:rds:us-east-1:{ACCOUNT}:cluster:prod",
                    "Endpoint": "prod.cluster-cabcmyaccount.us-east-1.rds.amazonaws.com",
                    "ReaderEndpoint": "prod.cluster-ro-cabcmyaccount.us-east-1.rds.amazonaws.com",
                }
            ]
        },
        {"DBClusterIdentifier": "prod"},
    )

    report = resolve(aws, "prod.cluster-cxyzotheracct.us-east-1.rds.amazonaws.com")

    assert report.status == "not_in_account"


# ------------------------------------------------ AWS failures are not misses


def test_expired_credentials_on_route53_are_an_error_not_a_miss(aws):
    aws.fail("route53", "list_hosted_zones", "ExpiredToken")

    with pytest.raises(RejectedCredentials):
        resolve(aws, "internal.example.com")


def test_route53_denied_and_nothing_found_elsewhere_is_an_error_not_a_miss(aws):
    aws.dns("api.example.com", "10.0.3.47")
    aws.fail("route53", "list_hosted_zones", "AccessDenied")
    for name in (PRIVATE, PUBLIC, PUBLIC_SECONDARY):
        aws.expect("ec2", "describe_network_interfaces", {"NetworkInterfaces": []}, address_filter(name, "10.0.3.47"))

    with pytest.raises(AccessDenied) as caught:
        resolve(aws, "api.example.com")

    assert caught.value.action == "route53:ListHostedZones"


def test_a_failed_lookup_behind_a_dns_cname_is_an_error_not_a_miss(aws):
    aws.dns("shop.example.com", "54.210.1.2", canonical=ALB_DNS)
    aws.expect("route53", "list_hosted_zones", zones())
    aws.fail("elbv2", "describe_load_balancers", "ExpiredToken")

    with pytest.raises(RejectedCredentials):
        resolve(aws, "shop.example.com")


# ------------------------------------------------------- DNS wildcard rules


def test_a_wildcard_does_not_cover_a_name_under_an_ancestor_that_has_other_names(aws):
    # *.example.com exists, but so does _acme-challenge.api.example.com, so DNS
    # stops at api.example.com and answers "no such name" for v2.api.example.com.
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect("route53", "list_resource_record_sets", records(), record_query(ZONE, "v2.api.example.com."))
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(value_record("_acme-challenge.api.example.com.", "TXT", '"token"')),
        record_query(ZONE, "\\052.api.example.com."),
    )

    report = resolve(aws, "v2.api.example.com")

    assert not report.found and report.matches == []


def test_a_wildcard_does_not_cover_a_name_under_an_ancestor_that_has_records(aws):
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect("route53", "list_resource_record_sets", records(), record_query(ZONE, "v2.api.example.com."))
    aws.expect("route53", "list_resource_record_sets", records(), record_query(ZONE, "\\052.api.example.com."))
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(value_record("api.example.com.", "MX", "10 mail.example.com.")),
        {**record_query(ZONE, "api.example.com."), "MaxItems": "1"},
    )

    report = resolve(aws, "v2.api.example.com")

    assert not report.found and report.matches == []


def test_a_wildcard_higher_up_covers_the_name_when_nothing_closer_exists(aws):
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect("route53", "list_resource_record_sets", records(), record_query(ZONE, "v2.api.example.com."))
    aws.expect("route53", "list_resource_record_sets", records(), record_query(ZONE, "\\052.api.example.com."))
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(value_record("www.example.com.", "A", "10.1.1.1")),
        {**record_query(ZONE, "api.example.com."), "MaxItems": "1"},
    )
    aws.expect(
        "route53",
        "list_resource_record_sets",
        records(value_record("\\052.example.com.", "A", "10.0.3.47")),
        record_query(ZONE, "\\052.example.com."),
    )
    aws.expect("ec2", "describe_network_interfaces", {"NetworkInterfaces": [eni(instance_id=INSTANCE)]}, address_filter(PRIVATE, "10.0.3.47"))
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE))

    match = resolve(aws, "v2.api.example.com").matches[0]

    assert chain(match.chain) == [("Route 53 record", "*.example.com"), ("network interface", ENI), ("EC2 instance", INSTANCE)]


def test_a_parent_zone_wildcard_is_not_used_for_a_name_inside_a_child_zone(aws):
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone(), hosted_zone("dev.example.com.", CHILD_ZONE)))
    aws.expect("route53", "list_resource_record_sets", records(), record_query(CHILD_ZONE, "x.dev.example.com."))
    aws.expect("route53", "list_resource_record_sets", records(), record_query(CHILD_ZONE, "\\052.dev.example.com."))
    # The parent zone is asked for the exact name only; its *.example.com is never requested.
    aws.expect("route53", "list_resource_record_sets", records(), record_query(ZONE, "x.dev.example.com."))

    report = resolve(aws, "x.dev.example.com")

    assert not report.found and report.matches == []
