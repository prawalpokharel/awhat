"""ARN -> the describe call for that service.

Most describe calls take a bare name, and a bare name resolves in whichever
account the credentials belong to. Every handler therefore checks that what
AWS returned is in the account the ARN names, so an ARN from another account
is never answered with a same-named resource from this one.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

from .classify import ParsedArn, Target, split_resource_id
from .context import AwsContext
from .elb import account_from_arn, classic_by_name, classic_match, lb_by_arn, lb_match, target_group_match
from .eni import lambda_hop, rds_instance_hop
from .model import NOT_LOOKED_UP, Hop, Match, Report
from .resource_id import lookup_resource_id

Handler = Callable[[AwsContext, ParsedArn], Optional[Match]]


class OtherAccount(Exception):
    """The name resolved, but to a resource in a different account than the ARN's."""

    def __init__(self, found_in: str):
        super().__init__(found_in)
        self.found_in = found_in


def _check_account(returned_arn: Optional[str], arn: ParsedArn) -> None:
    found_in = account_from_arn(returned_arn)
    if arn.account and found_in and found_in != arn.account:
        raise OtherAccount(found_in)


def _ec2(ctx: AwsContext, arn: ParsedArn) -> Optional[Match]:
    ident = arn.resource_id.split("/")[-1]
    known = split_resource_id(ident)
    if not known:
        return _parsed_only(arn, "awhat has no lookup for this EC2 resource type yet.")
    regions = [arn.region] if arn.region else None
    matches, failures = lookup_resource_id(ctx, known[0], ident, regions)
    if failures and not matches:
        raise failures[0]
    if not matches:
        return None
    match = matches[0]
    if arn.account and match.account and match.account != arn.account:
        match.note(
            f"The ARN says account {arn.account}, but AWS reports this resource is owned by {match.account}."
        )
    return match


def _elb(ctx: AwsContext, arn: ParsedArn) -> Optional[Match]:
    if arn.resource_type == "targetgroup":
        response = ctx.find("elbv2", arn.region, "describe_target_groups", TargetGroupArns=[arn.arn])
        groups = (response or {}).get("TargetGroups", [])
        return target_group_match(ctx, arn.region, groups[0]) if groups else None
    if arn.resource_type == "loadbalancer":
        parts = arn.resource_id.split("/")
        if len(parts) == 3 and parts[0] in ("app", "net", "gwy"):
            balancer = lb_by_arn(ctx, arn.region, arn.arn)
            return lb_match(ctx, arn.region, balancer) if balancer else None
        # Classic load balancers are looked up by name and the response carries
        # no account, so confirm the account through the caller's identity.
        caller = ctx.caller()
        if caller is None:
            return _parsed_only(
                arn,
                "Classic load balancers are looked up by name, and awhat could not confirm which "
                "account these credentials belong to, so it did not look this one up.",
            )
        if arn.account and caller["account"] != arn.account:
            raise OtherAccount(caller["account"])
        balancer = classic_by_name(ctx, arn.region, parts[0])
        if balancer is None:
            return None
        match = classic_match(ctx, arn.region, balancer)
        match.account = caller["account"]
        return match
    return _parsed_only(arn, "awhat has no lookup for this load balancing resource type yet.")


def _lambda(ctx: AwsContext, arn: ParsedArn) -> Optional[Match]:
    if arn.resource_type != "function":
        return _parsed_only(arn, "awhat only looks up Lambda functions, not this Lambda resource type.")
    name, _, qualifier = arn.resource_id.partition(":")
    params: Dict[str, Any] = {"FunctionName": name}
    if qualifier:
        params["Qualifier"] = qualifier
    config = ctx.find("lambda", arn.region, "get_function_configuration", **params)
    if config is None:
        return None
    _check_account(config.get("FunctionArn"), arn)
    vpc_config = config.get("VpcConfig") or {}
    hop = lambda_hop(config)
    if qualifier:
        hop.summary.append(f"version or alias {qualifier}")
    match = Match(
        chain=hop,
        account=arn.account,
        region=arn.region,
        vpc=vpc_config.get("VpcId") or None,
        subnets=vpc_config.get("SubnetIds") or [],
        name=config.get("FunctionName"),
    )
    if not match.vpc:
        match.note("This function is not attached to a VPC.")
    for group in vpc_config.get("SecurityGroupIds") or []:
        hop.add(Hop("security group", group, []))
    return match


def _rds(ctx: AwsContext, arn: ParsedArn) -> Optional[Match]:
    if arn.resource_type == "db":
        response = ctx.find("rds", arn.region, "describe_db_instances", DBInstanceIdentifier=arn.resource_id)
        databases = (response or {}).get("DBInstances", [])
        if not databases:
            return None
        _check_account(databases[0].get("DBInstanceArn"), arn)
        return rds_instance_match(arn.region, databases[0], arn.account)
    if arn.resource_type == "cluster":
        response = ctx.find("rds", arn.region, "describe_db_clusters", DBClusterIdentifier=arn.resource_id)
        clusters = (response or {}).get("DBClusters", [])
        if not clusters:
            return None
        _check_account(clusters[0].get("DBClusterArn"), arn)
        return rds_cluster_match(arn.region, clusters[0], arn.account)
    return _parsed_only(arn, "awhat only looks up RDS instances and clusters, not this RDS resource type.")


def rds_instance_match(region: str, database: Dict[str, Any], account: Optional[str] = None) -> Match:
    hop = rds_instance_hop(database)
    endpoint = (database.get("Endpoint") or {}).get("Address")
    if endpoint:
        hop.summary.append(endpoint)
    group = database.get("DBSubnetGroup") or {}
    if database.get("DBClusterIdentifier"):
        hop.add(Hop("RDS cluster", database["DBClusterIdentifier"], ["member of this cluster"]))
    return Match(
        chain=hop,
        account=account or account_from_arn(database.get("DBInstanceArn")),
        region=region,
        az=database.get("AvailabilityZone"),
        vpc=group.get("VpcId"),
        subnets=[s.get("SubnetIdentifier") for s in group.get("Subnets", [])],
        name=database.get("DBInstanceIdentifier"),
    )


def rds_cluster_match(region: str, cluster: Dict[str, Any], account: Optional[str] = None) -> Match:
    engine = " ".join(s for s in (cluster.get("Engine"), cluster.get("EngineVersion")) if s)
    hop = Hop(
        "RDS cluster",
        cluster.get("DBClusterIdentifier", "?"),
        [s for s in (engine, cluster.get("Status"), cluster.get("Endpoint")) if s],
        {
            "arn": cluster.get("DBClusterArn"),
            "endpoint": cluster.get("Endpoint"),
            "reader_endpoint": cluster.get("ReaderEndpoint"),
        },
    )
    for member in cluster.get("DBClusterMembers", []):
        role = "writer" if member.get("IsClusterWriter") else "reader"
        hop.add(Hop("RDS instance", member.get("DBInstanceIdentifier", "?"), [role]))
    return Match(
        chain=hop,
        account=account or account_from_arn(cluster.get("DBClusterArn")),
        region=region,
        name=cluster.get("DBClusterIdentifier"),
    )


def _s3(ctx: AwsContext, arn: ParsedArn) -> Optional[Match]:
    if arn.region or arn.account:
        # Access points, jobs and the like. Bucket ARNs have no region or account.
        return _parsed_only(arn, "awhat only looks up S3 buckets, not this S3 resource type.")
    bucket, _, key = arn.resource.partition("/")
    response = ctx.find("s3", None, "get_bucket_location", Bucket=bucket)
    if response is None:
        return None
    constraint = response.get("LocationConstraint")
    region = {None: "us-east-1", "": "us-east-1", "EU": "eu-west-1"}.get(constraint, constraint)
    hop = Hop("S3 bucket", bucket, [f"in {region}"], {"region": region})
    if key:
        hop.add(Hop("object key", key, ["not checked: awhat does not read bucket contents"]))
    return Match(chain=hop, region=region, name=bucket)


def _iam(ctx: AwsContext, arn: ParsedArn) -> Optional[Match]:
    name = arn.resource_id.split("/")[-1]
    if arn.resource_type == "role":
        response = ctx.find("iam", None, "get_role", RoleName=name)
        if response is None:
            return None
        role = response["Role"]
        _check_account(role.get("Arn"), arn)
        last_used = (role.get("RoleLastUsed") or {}).get("LastUsedDate")
        summary = [role.get("Description") or None, f"created {_date(role.get('CreateDate'))}"]
        summary.append(f"last used {_date(last_used)}" if last_used else "no recorded use")
        hop = Hop("IAM role", name, [s for s in summary if s], {"arn": role.get("Arn"), "path": role.get("Path")})
        return Match(chain=hop, account=arn.account, region="global", name=name)
    if arn.resource_type == "user":
        response = ctx.find("iam", None, "get_user", UserName=name)
        if response is None:
            return None
        user = response["User"]
        _check_account(user.get("Arn"), arn)
        summary = [f"created {_date(user.get('CreateDate'))}"]
        if user.get("PasswordLastUsed"):
            summary.append(f"console last used {_date(user['PasswordLastUsed'])}")
        hop = Hop("IAM user", name, summary, {"arn": user.get("Arn"), "path": user.get("Path")})
        return Match(chain=hop, account=arn.account, region="global", name=name)
    return _parsed_only(arn, "awhat only looks up IAM roles and users, not this IAM resource type.")


def _dynamodb(ctx: AwsContext, arn: ParsedArn) -> Optional[Match]:
    if arn.resource_type != "table":
        return _parsed_only(arn, "awhat only looks up DynamoDB tables, not this DynamoDB resource type.")
    name = arn.resource_id.split("/")[0]
    response = ctx.find("dynamodb", arn.region, "describe_table", TableName=name)
    if response is None:
        return None
    table = response["Table"]
    _check_account(table.get("TableArn"), arn)
    billing = (table.get("BillingModeSummary") or {}).get("BillingMode") or "PROVISIONED"
    summary = [table.get("TableStatus"), billing]
    if table.get("ItemCount") is not None:
        summary.append(f"about {table['ItemCount']} items")
    hop = Hop("DynamoDB table", name, [s for s in summary if s], {"arn": table.get("TableArn")})
    return Match(chain=hop, account=arn.account, region=arn.region, name=name)


def _parsed_only(arn: ParsedArn, why: str) -> Match:
    """No describe call for this ARN type: report what the ARN itself says."""
    kind = " ".join(s for s in (arn.service, arn.resource_type) if s)
    hop = Hop(kind, arn.resource_id or arn.resource, ["read from the ARN, not looked up"])
    return Match(
        chain=hop,
        account=arn.account or None,
        region=arn.region or "global",
        status=NOT_LOOKED_UP,
        notes=[why + " Everything shown comes from the ARN text; the resource may not exist."],
    )


def _date(value: Any) -> str:
    return value.date().isoformat() if hasattr(value, "date") else str(value)


HANDLERS: Dict[str, Handler] = {
    "ec2": _ec2,
    "elasticloadbalancing": _elb,
    "lambda": _lambda,
    "rds": _rds,
    "s3": _s3,
    "iam": _iam,
    "dynamodb": _dynamodb,
}


def resolve_arn(ctx: AwsContext, target: Target) -> Report:
    arn = target.arn
    assert arn is not None
    report = Report(target.raw, target.kind, target.description)
    report.regions = [arn.region or "global"]
    handler = HANDLERS.get(arn.service)
    try:
        if handler is None:
            match: Optional[Match] = _parsed_only(arn, f"awhat has no lookup for the {arn.service} service yet.")
        else:
            match = handler(ctx, arn)
    except OtherAccount as other:
        report.not_found = (
            f"These credentials are for account {other.found_in}, but the ARN is in account "
            f"{arn.account}. Use --profile with credentials for {arn.account}."
        )
        return report
    if match is not None:
        report.matches = [match]
        return report

    where = f" in {arn.region}" if arn.region else ""
    caller = ctx.caller()
    if arn.account and caller and caller["account"] != arn.account:
        report.not_found = (
            f"These credentials are for account {caller['account']}, but the ARN is in account "
            f"{arn.account}. Use --profile with credentials for {arn.account}."
        )
    elif arn.account and caller:
        report.not_found = f"No such resource{where} in account {arn.account}. It may have been deleted or renamed."
    else:
        report.not_found = (
            f"No such resource{where} for these credentials. It may have been deleted, or the "
            "credentials may be for a different account than the one that owns it (try --profile)."
        )
    return report
