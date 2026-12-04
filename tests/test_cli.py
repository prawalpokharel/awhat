import io
import json
import subprocess
import sys

import pytest
from builders import ACCOUNT, ENI, INSTANCE, VPC, address_filter, eni, instance, instance_filter, reservations
from conftest import FakeAws

from awhat import __version__
from awhat.cli import build_parser, main, make_context

PRIVATE = "addresses.private-ip-address"


def run(argv, aws=None):
    """Run the CLI in-process. Returns (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    factory = (lambda args: aws.ctx) if aws is not None else None
    code = main(argv, context_factory=factory, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def queue_instance_lookup(aws, address="10.0.3.47"):
    aws.expect(
        "ec2",
        "describe_network_interfaces",
        {"NetworkInterfaces": [eni(instance_id=INSTANCE)]},
        address_filter(PRIVATE, address),
    )
    aws.expect("ec2", "describe_instances", reservations(instance()), instance_filter(INSTANCE))


def test_text_output_for_an_ip(aws):
    queue_instance_lookup(aws)

    code, out, err = run(["10.0.3.47"], aws)

    assert code == 0 and err == ""
    assert out == (
        "10.0.3.47 · private IPv4 address\n"
        "\n"
        f"→ EC2 instance {INSTANCE} (web-1)\n"
        "\n"
        f"{ENI}  network interface  in-use\n"
        f"└─ {INSTANCE}  EC2 instance  web-1 · t3.medium · running\n"
        "\n"
        f"Account  {ACCOUNT}\n"
        "Region   us-east-1 (us-east-1a)\n"
        f"VPC      {VPC}\n"
        "Subnet   subnet-0aaa1111bbbb2222c\n"
        "Name     web-1\n"
    )


def test_json_output_is_machine_readable(aws):
    queue_instance_lookup(aws)

    code, out, _ = run(["10.0.3.47", "--json"], aws)

    payload = json.loads(out)
    assert code == 0
    assert payload["found"] is True
    assert payload["kind"] == "ipv4"
    assert payload["regions_searched"] == ["us-east-1"]
    match = payload["matches"][0]
    assert match["account"] == ACCOUNT and match["vpc"] == VPC and match["name"] == "web-1"
    assert match["chain"]["id"] == ENI
    assert match["chain"]["children"][0]["id"] == INSTANCE
    assert match["chain"]["children"][0]["attrs"]["launch_time"] == "2026-03-14T09:30:00+00:00"


def test_not_found_exits_1_and_says_where_it_looked(aws):
    for name in (PRIVATE, "association.public-ip", "addresses.association.public-ip"):
        aws.expect("ec2", "describe_network_interfaces", {"NetworkInterfaces": []})

    code, out, err = run(["10.9.9.9"], aws)

    assert code == 1 and err == ""
    assert "Not found. No network interface in this account holds 10.9.9.9 in us-east-1." in out
    assert "--all-regions" in out


def test_not_found_in_json(aws):
    aws.expect("ec2", "describe_instances", reservations())

    code, out, _ = run([INSTANCE, "--json"], aws)

    payload = json.loads(out)
    assert code == 1
    assert payload["found"] is False and payload["matches"] == []
    assert "No EC2 instance" in payload["not_found"]


def test_bad_input_exits_2_without_touching_aws():
    def explode(args):
        raise AssertionError("no AWS context should be built for unusable input")

    out, err = io.StringIO(), io.StringIO()
    code = main(["not a thing"], context_factory=explode, stdout=out, stderr=err)

    assert code == 2
    assert out.getvalue() == ""
    assert err.getvalue().startswith("awhat: Could not tell what that is.")


def test_access_denied_exits_3_and_names_the_missing_permission(aws):
    aws.fail("ec2", "describe_network_interfaces", "UnauthorizedOperation")

    code, out, err = run(["10.0.3.47"], aws)

    assert code == 3 and out == ""
    assert err == (
        "awhat: Access denied: these credentials are not allowed to call "
        "ec2:DescribeNetworkInterfaces in us-east-1.\n"
        "  Ask for the read-only IAM permission ec2:DescribeNetworkInterfaces.\n"
    )


def test_access_denied_in_json(aws):
    aws.fail("ec2", "describe_network_interfaces", "UnauthorizedOperation")

    code, out, err = run(["10.0.3.47", "--json"], aws)

    payload = json.loads(out)
    assert code == 3 and err == ""
    assert payload["found"] is False
    assert payload["status"] == "error"  # not "not_found": the lookup did not complete
    assert payload["error"]["kind"] == "access_denied"
    assert "ec2:DescribeNetworkInterfaces" in payload["error"]["message"]


def test_other_aws_errors_are_reported_not_dumped_as_tracebacks(aws):
    aws.fail("ec2", "describe_network_interfaces", "InternalError", "something broke")

    code, _, err = run(["10.0.3.47"], aws)

    assert code == 3
    assert err == "awhat: AWS returned an error in us-east-1: InternalError: something broke\n"


def test_missing_credentials_give_a_clear_message():
    # Real context, but the autouse fixture has removed every credential source,
    # so botocore fails while signing: before any network request is made.
    code, out, err = run([INSTANCE, "--region", "us-east-1"])

    assert code == 3 and out == ""
    assert err.startswith("awhat: No AWS credentials found.")
    assert "aws sso login" in err


def test_missing_credentials_mention_the_profile(monkeypatch, tmp_path):
    config = tmp_path / "config"
    config.write_text("[profile empty]\nregion = us-east-1\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))

    code, _, err = run([INSTANCE, "--profile", "empty"])

    assert code == 3
    assert "No AWS credentials found for profile 'empty'." in err


def test_unknown_profile_is_explained():
    code, _, err = run([INSTANCE, "--profile", "does-not-exist"])

    assert code == 3
    assert "AWS profile 'does-not-exist' does not exist." in err


def test_no_region_configured_is_a_usage_error():
    code, _, err = run(["10.0.3.47"])

    assert code == 2
    assert err.startswith("awhat: No AWS region to search.")
    assert "--all-regions" in err


def test_region_flags_reach_the_context():
    args = build_parser().parse_args(["10.0.3.47", "--region", "eu-west-1", "--region", "us-east-1", "--region", "eu-west-1"])

    ctx = make_context(args)

    assert ctx.regions() == ["eu-west-1", "us-east-1"]


def test_all_regions_asks_ec2_which_regions_are_enabled():
    aws = FakeAws(regions=[], all_regions=True)
    aws.expect("ec2", "describe_regions", {"Regions": [{"RegionName": "us-east-1"}, {"RegionName": "eu-west-1"}]}, {})
    for region in ("eu-west-1", "us-east-1"):
        aws.expect("ec2", "describe_instances", reservations(), instance_filter(INSTANCE), region=region)

    code, out, _ = run([INSTANCE, "--all-regions"], aws)

    aws.assert_all_used()
    assert code == 1
    assert "in any of the 2 enabled regions for this account. It is probably in another account (try --profile)." in out
    assert "--all-regions" not in out


def test_help_and_version(capsys):
    with pytest.raises(SystemExit) as helped:
        main(["--help"])
    assert helped.value.code == 0
    assert "--all-regions" in capsys.readouterr().out

    with pytest.raises(SystemExit) as versioned:
        main(["--version"])
    assert versioned.value.code == 0
    assert capsys.readouterr().out.strip() == f"awhat {__version__}"


def test_module_is_runnable():
    result = subprocess.run([sys.executable, "-m", "awhat", "--help"], capture_output=True, text=True)

    assert result.returncode == 0
    assert result.stdout.startswith("usage: awhat")


SUCCESS_KEYS = {
    "query", "kind", "description", "found", "status", "regions_searched", "regions_skipped",
    "searched_as", "dns", "matches", "notes", "not_found", "error",
}


def test_json_has_the_same_top_level_keys_for_success_miss_and_error(aws):
    queue_instance_lookup(aws)
    _, found, _ = run(["10.0.3.47", "--json"], aws)

    miss = FakeAws()
    miss.expect("ec2", "describe_instances", reservations())
    _, missed, _ = run([INSTANCE, "--json"], miss)

    denied = FakeAws()
    denied.fail("ec2", "describe_network_interfaces", "UnauthorizedOperation")
    _, errored, _ = run(["10.0.3.47", "--json"], denied)

    _, unusable, _ = run(["not a thing", "--json"])

    for document in (found, missed, errored, unusable):
        assert set(json.loads(document)) == SUCCESS_KEYS
    assert json.loads(found)["error"] is None
    assert json.loads(unusable)["error"]["kind"] == "usage"
    assert json.loads(found)["matches"][0]["subject"] == {"kind": "EC2 instance", "id": INSTANCE}
    assert json.loads(found)["matches"][0]["subnets"] == ["subnet-0aaa1111bbbb2222c"]


def test_a_miss_says_which_account_and_identity_were_searched(aws):
    aws.expect("ec2", "describe_instances", reservations())
    aws.caller(role="readonly")

    code, out, _ = run([INSTANCE], aws)

    assert code == 1
    assert out.rstrip().endswith(f"Searched as arn:aws:sts::{ACCOUNT}:assumed-role/readonly/me (account {ACCOUNT}).")


def test_a_miss_reports_the_caller_in_json(aws):
    aws.expect("ec2", "describe_instances", reservations())
    aws.caller()

    _, out, _ = run([INSTANCE, "--json"], aws)

    assert json.loads(out)["searched_as"]["account"] == ACCOUNT


def test_recognised_but_not_looked_up_exits_4(aws):
    code, out, _ = run([f"arn:aws:sqs:us-east-1:{ACCOUNT}:orders-queue", "--json"], aws)

    payload = json.loads(out)
    assert code == 4
    assert (payload["found"], payload["status"]) == (False, "not_looked_up")
    assert payload["matches"][0]["chain"]["summary"] == ["read from the ARN, not looked up"]


def test_recognised_but_absent_from_the_account_exits_1(aws):
    aws.expect("elbv2", "describe_load_balancers", {"LoadBalancers": []})
    aws.expect("elb", "describe_load_balancers", {"LoadBalancerDescriptions": []})

    code, out, _ = run(["someone-else-1.us-east-1.elb.amazonaws.com"], aws)

    assert code == 1
    assert "someone-else-1.us-east-1.elb.amazonaws.com  load balancer  not in this account" in out
    assert "Not found." not in out  # the chain and its note already say what was recognised


def test_an_internal_error_exits_70_with_a_report_request():
    def broken(args):
        raise RuntimeError("boom")

    out, err = io.StringIO(), io.StringIO()
    code = main(["10.0.3.47"], context_factory=broken, stdout=out, stderr=err)

    assert code == 70
    assert err.getvalue() == (
        "awhat: internal error: RuntimeError: boom\n"
        "  This is a bug in awhat. Please report it with the command you ran.\n"
    )


def test_aws_region_environment_variable_is_honoured(monkeypatch):
    monkeypatch.setenv("AWS_REGION", "ap-southeast-2")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-1")

    ctx = make_context(build_parser().parse_args(["10.0.3.47"]))

    assert ctx.regions() == ["ap-southeast-2"]


def test_aws_default_region_still_works(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-1")

    assert make_context(build_parser().parse_args(["10.0.3.47"])).regions() == ["us-west-1"]


@pytest.mark.parametrize("region", ["us-east-1,eu-west-1", "us east 1"])
def test_a_malformed_region_is_a_usage_error_not_a_traceback(region):
    code, out, err = run([INSTANCE, "--region", region])

    assert code == 2 and out == ""
    assert err.startswith("awhat: ") and "Traceback" not in err
    assert region in err


def test_a_bad_aws_profile_variable_is_named_in_the_message(monkeypatch):
    monkeypatch.setenv("AWS_PROFILE", "stale")

    code, _, err = run([INSTANCE, "--region", "us-east-1"])

    assert code == 3
    assert "AWS profile 'stale' (from the AWS_PROFILE environment variable) does not exist." in err


def test_output_falls_back_to_ascii_when_the_terminal_cannot_draw_boxes(aws):
    queue_instance_lookup(aws)
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="ascii")

    code = main(["10.0.3.47"], context_factory=lambda args: aws.ctx, stdout=stream, stderr=io.StringIO())
    stream.flush()

    text = raw.getvalue().decode("ascii")
    assert code == 0
    assert f"-> EC2 instance {INSTANCE} (web-1)" in text
    assert f"`- {INSTANCE}  EC2 instance  web-1 | t3.medium | running" in text


def test_a_closed_pipe_is_not_an_error(aws):
    class ClosedPipe(io.StringIO):
        def write(self, text):
            raise BrokenPipeError()

    queue_instance_lookup(aws)

    assert main(["10.0.3.47"], context_factory=lambda args: aws.ctx, stdout=ClosedPipe(), stderr=io.StringIO()) == 0


def test_help_documents_every_exit_code(capsys):
    with pytest.raises(SystemExit):
        main(["--help"])
    text = capsys.readouterr().out

    for code in ("0 ", "1 ", "2 ", "3 ", "4 ", "70 "):
        assert f"\n  {code}" in text


def test_expired_credentials_on_a_hostname_exit_3_not_1(aws):
    aws.fail("route53", "list_hosted_zones", "ExpiredToken")

    code, out, err = run(["internal.example.com"], aws)

    assert code == 3 and out == ""
    assert "AWS rejected these credentials" in err


def test_a_name_the_terminal_cannot_encode_is_escaped_not_a_traceback(aws):
    aws.expect("ec2", "describe_network_interfaces", {"NetworkInterfaces": [eni(instance_id=INSTANCE)]})
    aws.expect("ec2", "describe_instances", reservations(instance(name="caf\u00e9-web")))
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="ascii")

    code = main(["10.0.3.47"], context_factory=lambda args: aws.ctx, stdout=stream, stderr=io.StringIO())
    stream.flush()

    assert code == 0
    assert "caf\\xe9-web" in raw.getvalue().decode("ascii")


def test_something_recognised_but_not_looked_up_makes_no_aws_call_at_all(aws):
    # No response is queued, so any AWS call (including sts:GetCallerIdentity) would be recorded.
    code, out, _ = run(["arn:aws:sqs:us-east-1:123456789012:jobs", "--json"], aws)

    assert code == 4
    assert json.loads(out)["searched_as"] is None
    assert aws._clients == {}
