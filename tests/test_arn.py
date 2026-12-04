from builders import (
    ACCOUNT,
    ALB_ARN,
    INSTANCE,
    INSTANCE_B,
    SG,
    SUBNET,
    TG_ARN,
    VPC,
    WHEN,
    health,
    instance,
    instance_filter,
    queue_alb_chain,
    reservations,
    target_group,
)

from awhat.arn import resolve_arn
from awhat.classify import classify
from awhat.render import render_text


def chain(hop):
    out = [(hop.kind, hop.id)]
    for child in hop.children:
        out.extend(chain(child))
    return out


def test_ec2_instance_arn_uses_the_region_in_the_arn(make_aws):
    aws = make_aws(regions=["us-east-1"])
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE), region="eu-west-1")

    report = resolve_arn(aws.ctx, classify(f"arn:aws:ec2:eu-west-1:{ACCOUNT}:instance/{INSTANCE}"))

    assert report.regions == ["eu-west-1"]
    assert report.matches[0].region == "eu-west-1"
    assert report.matches[0].chain.id == INSTANCE


def test_load_balancer_arn_walks_to_targets(aws):
    queue_alb_chain(aws, by="arn")

    match = resolve_arn(aws.ctx, classify(ALB_ARN)).matches[0]

    assert chain(match.chain) == [
        ("application load balancer", "prod-api"),
        ("target group", "prod-api-tg"),
        ("EC2 instance", INSTANCE),
        ("EC2 instance", INSTANCE_B),
    ]
    assert (match.account, match.vpc) == (ACCOUNT, VPC)
    assert match.subnet.startswith(SUBNET)


def test_target_group_arn(aws):
    aws.expect("elbv2", "describe_target_groups", {"TargetGroups": [target_group()]}, {"TargetGroupArns": [TG_ARN]})
    aws.expect("elbv2", "describe_target_health", health((INSTANCE, "healthy")), {"TargetGroupArn": TG_ARN})
    aws.expect("ec2", "describe_instances", reservations(instance(INSTANCE, "api-1")), instance_filter(INSTANCE))

    match = resolve_arn(aws.ctx, classify(TG_ARN)).matches[0]

    assert match.chain.summary == ["HTTP:8080", "instance targets", "1 healthy", "attached to prod-api"]
    assert match.chain.children[0].summary == ["api-1", "port 8080", "healthy"]
    assert match.vpc == VPC


def test_classic_load_balancer_arn(aws):
    aws.caller()
    aws.expect(
        "elb",
        "describe_load_balancers",
        {
            "LoadBalancerDescriptions": [
                {
                    "LoadBalancerName": "legacy-web",
                    "DNSName": "legacy-web-123.us-east-1.elb.amazonaws.com",
                    "Scheme": "internet-facing",
                    "VPCId": VPC,
                    "Subnets": [SUBNET],
                    "Instances": [{"InstanceId": INSTANCE}],
                }
            ]
        },
        {"LoadBalancerNames": ["legacy-web"]},
    )
    aws.expect(
        "elb",
        "describe_instance_health",
        {"InstanceStates": [{"InstanceId": INSTANCE, "State": "InService"}]},
        {"LoadBalancerName": "legacy-web"},
    )
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE))

    match = resolve_arn(
        aws.ctx, classify(f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:loadbalancer/legacy-web")
    ).matches[0]

    assert chain(match.chain) == [("classic load balancer", "legacy-web"), ("EC2 instance", INSTANCE)]
    assert match.chain.children[0].summary == ["web-1", "InService"]
    assert (match.account, match.vpc) == (ACCOUNT, VPC)


def test_lambda_function_arn_shows_its_vpc(aws):
    aws.expect(
        "lambda",
        "get_function_configuration",
        {
            "FunctionName": "resize",
            "FunctionArn": f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:resize",
            "Runtime": "python3.12",
            "State": "Active",
            "VpcConfig": {"VpcId": VPC, "SubnetIds": [SUBNET], "SecurityGroupIds": [SG]},
        },
        {"FunctionName": "resize", "Qualifier": "prod"},
    )

    match = resolve_arn(aws.ctx, classify(f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:resize:prod")).matches[0]

    assert chain(match.chain) == [("Lambda function", "resize"), ("security group", SG)]
    assert match.chain.summary == ["python3.12", "Active", "version or alias prod"]
    assert (match.vpc, match.subnet, match.name) == (VPC, SUBNET, "resize")


def test_lambda_function_outside_a_vpc(aws):
    aws.expect("lambda", "get_function_configuration", {"FunctionName": "resize", "Runtime": "nodejs22.x"})

    match = resolve_arn(aws.ctx, classify(f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:resize")).matches[0]

    assert match.vpc is None
    assert match.notes == ["This function is not attached to a VPC."]


def test_rds_instance_arn(aws):
    aws.expect(
        "rds",
        "describe_db_instances",
        {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "orders",
                    "DBInstanceClass": "db.r6g.large",
                    "Engine": "postgres",
                    "EngineVersion": "16.4",
                    "DBInstanceStatus": "available",
                    "MultiAZ": True,
                    "AvailabilityZone": "us-east-1a",
                    "Endpoint": {"Address": "orders.abc123.us-east-1.rds.amazonaws.com", "Port": 5432},
                    "DBSubnetGroup": {"VpcId": VPC, "Subnets": [{"SubnetIdentifier": SUBNET}]},
                }
            ]
        },
        {"DBInstanceIdentifier": "orders"},
    )

    match = resolve_arn(aws.ctx, classify(f"arn:aws:rds:us-east-1:{ACCOUNT}:db:orders")).matches[0]

    assert match.chain.summary == [
        "postgres 16.4",
        "db.r6g.large",
        "available",
        "Multi-AZ",
        "orders.abc123.us-east-1.rds.amazonaws.com",
    ]
    assert (match.account, match.vpc, match.subnet, match.az) == (ACCOUNT, VPC, SUBNET, "us-east-1a")


def test_rds_cluster_arn_lists_members(aws):
    aws.expect(
        "rds",
        "describe_db_clusters",
        {
            "DBClusters": [
                {
                    "DBClusterIdentifier": "orders",
                    "Engine": "aurora-postgresql",
                    "Status": "available",
                    "Endpoint": "orders.cluster-abc.us-east-1.rds.amazonaws.com",
                    "DBClusterMembers": [
                        {"DBInstanceIdentifier": "orders-1", "IsClusterWriter": True},
                        {"DBInstanceIdentifier": "orders-2", "IsClusterWriter": False},
                    ],
                }
            ]
        },
        {"DBClusterIdentifier": "orders"},
    )

    match = resolve_arn(aws.ctx, classify(f"arn:aws:rds:us-east-1:{ACCOUNT}:cluster:orders")).matches[0]

    assert [(c.id, c.summary) for c in match.chain.children] == [("orders-1", ["writer"]), ("orders-2", ["reader"])]


def test_s3_bucket_arn_reports_the_bucket_region(aws):
    aws.expect("s3", "get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "my-bucket"})

    match = resolve_arn(aws.ctx, classify("arn:aws:s3:::my-bucket/reports/2026.csv")).matches[0]

    assert chain(match.chain) == [("S3 bucket", "my-bucket"), ("object key", "reports/2026.csv")]
    assert match.region == "eu-west-1"


def test_s3_bucket_in_us_east_1_has_no_location_constraint(aws):
    aws.expect("s3", "get_bucket_location", {})

    assert resolve_arn(aws.ctx, classify("arn:aws:s3:::my-bucket")).matches[0].region == "us-east-1"


def test_iam_role_arn(aws):
    aws.expect(
        "iam",
        "get_role",
        {
            "Role": {
                "Path": "/service/",
                "RoleName": "deploy",
                "RoleId": "AROAEXAMPLEEXAMPLE00",
                "Arn": f"arn:aws:iam::{ACCOUNT}:role/service/deploy",
                "CreateDate": WHEN,
                "Description": "CI deploys",
                "RoleLastUsed": {"LastUsedDate": WHEN, "Region": "us-east-1"},
            }
        },
        {"RoleName": "deploy"},
    )

    match = resolve_arn(aws.ctx, classify(f"arn:aws:iam::{ACCOUNT}:role/service/deploy")).matches[0]

    assert match.chain.summary == ["CI deploys", "created 2026-03-14", "last used 2026-03-14"]
    assert (match.account, match.region) == (ACCOUNT, "global")


def test_dynamodb_table_arn(aws):
    aws.expect(
        "dynamodb",
        "describe_table",
        {"Table": {"TableName": "sessions", "TableStatus": "ACTIVE", "ItemCount": 1200, "BillingModeSummary": {"BillingMode": "PAY_PER_REQUEST"}}},
        {"TableName": "sessions"},
    )

    match = resolve_arn(aws.ctx, classify(f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/sessions/index/by-user")).matches[0]

    assert match.chain.summary == ["ACTIVE", "PAY_PER_REQUEST", "about 1200 items"]


def test_unsupported_service_reports_what_the_arn_says_without_calling_aws(aws):
    report = resolve_arn(aws.ctx, classify(f"arn:aws:sqs:us-east-1:{ACCOUNT}:orders-queue"))

    match = report.matches[0]
    assert (match.chain.kind, match.chain.id) == ("sqs", "orders-queue")
    assert (match.account, match.region) == (ACCOUNT, "us-east-1")
    assert "no lookup for the sqs service" in match.notes[0]
    assert match.status == "not_looked_up" and report.status == "not_looked_up" and not report.found
    assert "read from the ARN, not looked up" in render_text(report)


def test_arn_for_a_deleted_resource_is_not_found(aws):
    aws.fail("lambda", "get_function_configuration", "ResourceNotFoundException")

    report = resolve_arn(aws.ctx, classify(f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:gone"))

    assert not report.found
    assert "No such resource in us-east-1 for these credentials" in report.not_found


OTHER = "999999999999"


def test_not_found_says_so_when_the_arn_is_in_the_callers_own_account(aws):
    aws.fail("lambda", "get_function_configuration", "ResourceNotFoundException")
    aws.caller()

    report = resolve_arn(aws.ctx, classify(f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:gone"))

    assert report.not_found == f"No such resource in us-east-1 in account {ACCOUNT}. It may have been deleted or renamed."


def test_not_found_points_at_the_other_account_when_credentials_do_not_match(aws):
    aws.fail("lambda", "get_function_configuration", "ResourceNotFoundException")
    aws.caller()

    report = resolve_arn(aws.ctx, classify(f"arn:aws:lambda:us-east-1:{OTHER}:function:gone"))

    assert report.not_found == (
        f"These credentials are for account {ACCOUNT}, but the ARN is in account {OTHER}. "
        f"Use --profile with credentials for {OTHER}."
    )


def test_iam_role_arn_from_another_account_is_not_answered_with_the_local_role(aws):
    aws.expect(
        "iam",
        "get_role",
        {"Role": {"Path": "/", "RoleName": "Admin", "RoleId": "AROAEXAMPLEEXAMPLE00", "Arn": f"arn:aws:iam::{ACCOUNT}:role/Admin", "CreateDate": WHEN}},
        {"RoleName": "Admin"},
    )

    report = resolve_arn(aws.ctx, classify(f"arn:aws:iam::{OTHER}:role/Admin"))

    assert not report.found and report.matches == []
    assert f"These credentials are for account {ACCOUNT}, but the ARN is in account {OTHER}" in report.not_found


def test_lambda_arn_from_another_account_is_not_answered_with_the_local_function(aws):
    aws.expect("lambda", "get_function_configuration", {"FunctionName": "resize", "FunctionArn": f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:resize"})

    report = resolve_arn(aws.ctx, classify(f"arn:aws:lambda:us-east-1:{OTHER}:function:resize"))

    assert not report.found and OTHER in report.not_found


def test_rds_arn_from_another_account_is_not_answered_with_the_local_instance(aws):
    aws.expect("rds", "describe_db_instances", {"DBInstances": [{"DBInstanceIdentifier": "orders", "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT}:db:orders"}]})

    report = resolve_arn(aws.ctx, classify(f"arn:aws:rds:us-east-1:{OTHER}:db:orders"))

    assert not report.found and OTHER in report.not_found


def test_dynamodb_arn_from_another_account_is_not_answered_with_the_local_table(aws):
    aws.expect("dynamodb", "describe_table", {"Table": {"TableName": "sessions", "TableArn": f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/sessions"}})

    report = resolve_arn(aws.ctx, classify(f"arn:aws:dynamodb:us-east-1:{OTHER}:table/sessions"))

    assert not report.found and OTHER in report.not_found


def test_classic_load_balancer_arn_from_another_account_is_not_looked_up_by_name(aws):
    aws.caller()

    report = resolve_arn(aws.ctx, classify(f"arn:aws:elasticloadbalancing:us-east-1:{OTHER}:loadbalancer/legacy-web"))

    assert not report.found and OTHER in report.not_found


def test_iam_user_arn(aws):
    aws.expect(
        "iam",
        "get_user",
        {"User": {"Path": "/", "UserName": "ci", "UserId": "AIDAEXAMPLEEXAMPLE00", "Arn": f"arn:aws:iam::{ACCOUNT}:user/ci", "CreateDate": WHEN, "PasswordLastUsed": WHEN}},
        {"UserName": "ci"},
    )

    match = resolve_arn(aws.ctx, classify(f"arn:aws:iam::{ACCOUNT}:user/ci")).matches[0]

    assert (match.chain.kind, match.chain.id) == ("IAM user", "ci")
    assert match.chain.summary == ["created 2026-03-14", "console last used 2026-03-14"]


def test_s3_arns_that_are_not_buckets_are_not_sent_to_the_bucket_api(aws):
    report = resolve_arn(aws.ctx, classify(f"arn:aws:s3:us-west-2:{ACCOUNT}:accesspoint/foo"))

    assert report.status == "not_looked_up"
    assert "only looks up S3 buckets" in report.matches[0].notes[0]


def test_ec2_arn_whose_account_disagrees_with_the_owner_gets_a_note(aws):
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE))

    match = resolve_arn(aws.ctx, classify(f"arn:aws:ec2:us-east-1:{OTHER}:instance/{INSTANCE}")).matches[0]

    assert match.notes == [f"The ARN says account {OTHER}, but AWS reports this resource is owned by {ACCOUNT}."]


def test_classic_load_balancer_arn_is_not_looked_up_when_the_account_cannot_be_confirmed(aws):
    aws.fail("sts", "get_caller_identity", "InternalError")

    report = resolve_arn(aws.ctx, classify(f"arn:aws:elasticloadbalancing:us-east-1:{OTHER}:loadbalancer/legacy-web"))

    assert report.status == "not_looked_up"
    assert "could not confirm which account" in report.matches[0].notes[0]


def test_classic_load_balancer_named_like_a_type_prefix_is_looked_up_as_classic(aws):
    aws.caller()
    aws.expect("elb", "describe_load_balancers", {"LoadBalancerDescriptions": []}, {"LoadBalancerNames": ["app"]})

    report = resolve_arn(aws.ctx, classify(f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:loadbalancer/app"))

    assert not report.found
