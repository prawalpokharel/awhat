# Contributing to awhat

Contributions are welcome. awhat is small on purpose, and most changes fit in one file plus a test.

## The most useful contribution

Run awhat against a real AWS account and report where it is wrong.

The test suite checks every request and response against botocore's service models, but it cannot check how AWS labels things in practice: the description on a load balancer's network interface, the shape of an RDS endpoint name, how Route 53 orders wildcard records. Those are the parts most likely to be wrong.

[Open an issue](https://github.com/prawalpokharel/awhat/issues/new/choose) with:

- the command you ran;
- what awhat printed, ideally with `--json`;
- what the right answer was and how you know, for example the relevant part of `aws ec2 describe-network-interfaces` output.

Before posting, replace real account numbers, resource IDs, IP addresses and hostnames with made-up ones of the same shape, and never paste credentials. `--json` output includes ARNs and the identity you ran as, so read it through first.

Reports that awhat got something right are useful too, especially for the interface owners listed under "Limits" in the README.

## Set up

You need Python 3.9 or newer. No AWS account is needed to develop or to run the tests.

```bash
git clone https://github.com/prawalpokharel/awhat
cd awhat
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/python -m pytest
```

The pip upgrade is required on macOS, whose bundled pip cannot do an editable install from `pyproject.toml`. The suite takes about ten seconds and must pass before and after your change.

Lint with [ruff](https://docs.astral.sh/ruff/), which the `dev` extra installs; the rules are pinned in `pyproject.toml`:

```bash
.venv/bin/ruff check src tests
```

## How the tests work

No test talks to AWS. `tests/conftest.py` provides an `aws` fixture whose boto3 clients are wrapped in `botocore.stub.Stubber`:

```python
def test_subnet(aws):
    aws.expect(
        "ec2",
        "describe_subnets",
        {"Subnets": [{"SubnetId": SUBNET, "VpcId": VPC, "CidrBlock": "10.0.1.0/24"}]},
        {"SubnetIds": [SUBNET]},   # the exact request awhat must send
    )

    match = resolve_resource_id(aws.ctx, classify(SUBNET)).matches[0]

    assert match.vpc == VPC
```

- `aws.expect(service, method, response, params)` queues one response and asserts the request. The Stubber rejects parameters and response fields that do not exist in the real API.
- `aws.fail(service, method, code)` queues an AWS error.
- `aws.dns(hostname, *addresses)` sets what the fake DNS resolver returns.
- `aws.caller()` queues the `sts:GetCallerIdentity` answer awhat asks for after a miss.
- A call that was not queued fails the test, and so does a queued response that was never used. The one exception is `sts:GetCallerIdentity`, which is best-effort: if you leave out `aws.caller()`, the result simply has no `searched_as`.
- An autouse fixture removes all AWS settings from the environment and refuses real network connections and DNS lookups.

`tests/builders.py` has builders for common responses: `eni()`, `instance()`, `alb()`, `hosted_zone()`.

The Stubber does not know what EC2 filter names mean or how AWS words free-text fields. When your change depends on one, link the AWS documentation page in the pull request, or say that you checked it against a real account.

## Where things go

| To add | Edit | Test |
| --- | --- | --- |
| A resource ID prefix, such as `lt-` | `ID_PREFIXES` in `classify.py`, then a `Spec` in `SPECS` in `resource_id.py`, or a handler function in `HANDLERS` if it needs follow-up calls | A case in `test_table_driven_resource_types` |
| An ARN type | A handler in `HANDLERS` in `arn.py`. It must call `_check_account` on the ARN that AWS returns, so an ARN from another account is never answered with a local resource of the same name | `tests/test_arn.py`, including a cross-account case |
| An owner of a network interface | `owner_of` in `eni.py`, and `_follow_owner` if it needs a lookup | A row in `test_owner_is_read_from_the_interface` |
| An AWS-issued hostname shape | `identify_endpoint` in `hostname.py`. Add it to `LOOKED_UP` and `Tracer._look_up` if it can be looked up, or to `LABELS` if it is only recognised | A row in `test_aws_issued_hostnames_are_recognised_by_shape` |

Every AWS call goes through `ctx.call`, `ctx.pages` or `ctx.find` in `context.py`, never a raw client. That is where errors are translated and regions are handled.

### Calling a service awhat does not use yet

Check these in `context.py`:

- `IAM_PREFIX`, if the boto3 client name differs from the IAM action prefix (as `elbv2` and `elasticloadbalancing` do).
- `GLOBAL_SERVICES`, if the service has a single global endpoint.
- `NOT_FOUND_CODES` and `NOT_FOUND_SUFFIXES`, so that `ctx.find` returns `None` for the service's "no such resource" error instead of raising.
- `ACCESS_DENIED_CODES`, if the service uses an unusual access-denied code.

### Documentation the tests check for you

`tests/test_readme.py` fails when the README and the code disagree about:

- the IAM policy (compared with the calls found in the source);
- the sample output;
- the exit codes;
- the top-level JSON keys.

If you change output on purpose, run the failing test, read the diff, and paste the new output into the README.

### Documentation you must update by hand

The "What it understands" table and the "Limits" list in the README.

## Conventions

- **Read-only.** awhat calls only `Describe*`, `List*` and `Get*` operations, and does not read data such as objects, secrets or parameter values. A test enforces the naming.
- **One runtime dependency.** `boto3` only.
- **Python 3.9 compatible.** Use `from __future__ import annotations`.
- **Say what is known.** Every match has a `status`: `found` (confirmed by an AWS lookup), `not_in_account` (looked up and absent) or `not_looked_up` (recognised from its shape only). Exit code 0 is reserved for `found`. Do not report something as found because its name looks right.
- **A failed follow-up is a note, not a crash.** If the first lookup succeeds and a later one fails, show what was found and add a note with `exc.reason`. Catch `RegionError`, which covers access denied, throttling, unreachable endpoints and any other error AWS returns. See `lb_match` in `elb.py`.
- **Messages say what to do next.** A miss names the regions searched and suggests a flag the user has not already passed.
- **Output is an interface.** `Hop.kind` is both the label in the text view and the value in JSON, so renaming one is a breaking change. Keys in `attrs` are snake_case. Lists are never shortened in the data; the text renderer shortens them (`MAX_CHILDREN` in `render.py`).

## Pull requests

1. For anything larger than a bug fix or one new resource type, open an issue first so the approach can be agreed before you build it.
2. Keep the change focused, with tests in the same pull request.
3. Run the tests and the linter, and include the results.
4. Say what you verified against a real account. "Not verified against AWS" is an acceptable answer, and reviewers need to know it.

## Releasing (maintainers)

1. Change `__version__` in `src/awhat/__init__.py` and merge it to `main`.
2. Publish a GitHub release whose tag is `v` plus that version, for example `v0.1.1`.

The `publish` workflow then builds the package and uploads it to PyPI. It uses PyPI's trusted publishing, so no token is stored in the repository, and it refuses to run if the tag and the version disagree. A PyPI version number can never be reused, so check the version before publishing the release.
