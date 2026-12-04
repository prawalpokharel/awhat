"""The README's sample output must be exactly what the code prints."""

import io
import json
import re
from pathlib import Path

from builders import (
    ACCOUNT,
    ALB_DNS,
    INSTANCE,
    SG,
    VPC,
    alias_record,
    eni,
    hosted_zone,
    instance,
    queue_alb_chain,
    records,
    reservations,
    zones,
)

from awhat.cli import main

README = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")


def output_of(argv, aws, expect=0):
    out = io.StringIO()
    code = main(argv, context_factory=lambda args: aws.ctx, stdout=out, stderr=out)
    assert code == expect
    return f"$ awhat {' '.join(argv)}\n{out.getvalue()}"


def test_private_ip_sample(aws):
    aws.expect("ec2", "describe_network_interfaces", {"NetworkInterfaces": [eni(instance_id=INSTANCE)]})
    aws.expect("ec2", "describe_instances", reservations(instance()))

    assert output_of(["10.0.3.47"], aws) in README


def test_hostname_sample(aws):
    aws.dns("api.example.com", "54.210.1.2", "54.210.1.3")
    aws.expect("route53", "list_hosted_zones", zones(hosted_zone()))
    aws.expect("route53", "list_resource_record_sets", records(alias_record("api.example.com.", f"dualstack.{ALB_DNS}.")))
    queue_alb_chain(aws, by="dns")

    assert output_of(["api.example.com"], aws) in README


def test_security_group_sample(aws):
    aws.expect(
        "ec2",
        "describe_security_groups",
        {
            "SecurityGroups": [
                {
                    "GroupId": SG,
                    "GroupName": "web",
                    "OwnerId": ACCOUNT,
                    "VpcId": VPC,
                    "IpPermissions": [
                        {"IpProtocol": "tcp", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                        {"IpProtocol": "tcp", "UserIdGroupPairs": [{"GroupId": "sg-0fedcba9876543210"}]},
                    ],
                    "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
                }
            ]
        },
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
    )

    assert output_of([SG], aws) in README


def test_miss_sample(aws):
    for _ in range(3):
        aws.expect("ec2", "describe_network_interfaces", {"NetworkInterfaces": []})
    aws.caller(role="readonly")

    assert output_of(["10.9.9.9"], aws, expect=1) in README


def documented_policy():
    return json.loads(re.search(r"```json\n(.*?)\n```", README, re.S).group(1))["Statement"][0]["Action"]


def test_documented_policy_is_read_only():
    actions = documented_policy()

    assert actions and len(actions) == len(set(actions))
    for action in actions:
        assert action.split(":")[1].startswith(("Describe", "List", "Get")), action


def test_documented_policy_lists_exactly_the_apis_the_code_calls():
    """Scan the source for AWS calls and compare them with the README policy.

    Works for any service: the API name comes from botocore's own model, and
    the IAM prefix from `awhat.context.IAM_PREFIX`. `sts:GetCallerIdentity` is
    left out on purpose because it needs no IAM permission.
    """
    import boto3

    from awhat.context import IAM_PREFIX

    source_dir = Path(__file__).resolve().parent.parent / "src" / "awhat"
    source = "\n".join(path.read_text(encoding="utf-8") for path in sorted(source_dir.glob("*.py")))
    calls = set(re.findall(r'(?:ctx|self)\.(?:call|pages|find)\(\s*"([a-z0-9]+)",\s*[^,]+,\s*"([a-z_]+)"', source))
    calls |= {("ec2", op) for op in re.findall(r'_one\(\s*ctx,\s*region,\s*"([a-z_]+)"', source)}
    calls |= {("ec2", op) for op in re.findall(r'Spec\(\s*"([a-z_]+)"', source)}
    calls = {call for call in calls if call[0] != "sts"}

    session = boto3.Session(aws_access_key_id="testing", aws_secret_access_key="testing", region_name="us-east-1")
    used = set()
    for service, operation in calls:
        api = session.client(service).meta.method_to_api_mapping[operation]
        used.add(f"{IAM_PREFIX.get(service, service)}:{api}")
    documented = set(documented_policy())

    assert len(used) >= 25, "the scan stopped finding the calls; update its patterns"
    assert used - documented == set(), "add these to the policy in README.md"
    assert documented - used == set(), "README.md lists permissions the code never uses"


def test_documented_exit_codes_match_the_code():
    from awhat import errors

    documented = {int(code) for code in re.findall(r"^\| (\d+) \| ", README, re.M)}

    assert documented == {
        errors.EXIT_OK,
        errors.EXIT_NOT_FOUND,
        errors.EXIT_USAGE,
        errors.EXIT_AWS,
        errors.EXIT_NOT_LOOKED_UP,
        errors.EXIT_INTERNAL,
    }


def test_documented_json_keys_match_the_report():
    from awhat.model import Report

    section = README[README.index("## JSON") : README.index("## IAM permissions")]
    listed = re.findall(r"`([a-z_]+)`", section.split("\n\n")[2])

    assert listed == list(Report("x", "ipv4", "private IPv4 address").to_dict())
