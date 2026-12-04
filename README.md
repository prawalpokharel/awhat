# awhat

[![tests](https://github.com/prawalpokharel/awhat/actions/workflows/tests.yml/badge.svg)](https://github.com/prawalpokharel/awhat/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)

Paste an AWS IP address, hostname, ARN or resource ID and find out what it is, where it lives, and what sits behind it.

> **Status: pre-alpha.** awhat has not been run against a live AWS account yet. Every request and response is tested against botocore's service models, but how AWS labels things in practice (see [Limits](#limits)) is unconfirmed. Check its first answers against the console, and please [report](CONTRIBUTING.md) what is wrong.

```text
$ awhat 10.0.3.47
10.0.3.47 · private IPv4 address

→ EC2 instance i-0123456789abcdef0 (web-1)

eni-0a1b2c3d4e5f67890  network interface  in-use
└─ i-0123456789abcdef0  EC2 instance  web-1 · t3.medium · running

Account  123456789012
Region   us-east-1 (us-east-1a)
VPC      vpc-0aaa1111bbbb2222c
Subnet   subnet-0aaa1111bbbb2222c
Name     web-1
```

Read-only. One dependency: `boto3`.

## Why

Two questions come up constantly and take several calls each to answer by hand:

- **"What is 10.0.3.47?"** You pick the right `describe-network-interfaces` filter, decode the interface's description to see what owns it, then describe the owner.
- **"What actually serves api.example.com?"** You find the Route 53 record, follow the alias, list load balancers to match a DNS name (there is no filter for it), then list target groups and target health.

awhat does each in one command. For a resource ID or ARN in a region you already know, it adds less: a one-line summary, plus `--all-regions` when you do not know the region.

## Install

Requires Python 3.9 or newer and git. awhat is not on PyPI yet, so install it from GitHub.

With [pipx](https://pipx.pypa.io), which puts the `awhat` command on your PATH:

```bash
pipx install git+https://github.com/prawalpokharel/awhat
```

Or in a virtual environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install git+https://github.com/prawalpokharel/awhat
.venv/bin/awhat --version
```

The `--upgrade pip` step is there because the pip bundled with macOS is several years old.

## Use

awhat uses the AWS credentials you already have, through boto3's standard chain: environment variables, `~/.aws` profiles, SSO sessions, instance and container roles. The AWS CLI does not need to be installed.

It searches one region unless told otherwise. The region comes from `--region`, then `AWS_REGION`, then `AWS_DEFAULT_REGION`, then your profile.

```bash
awhat 10.0.3.47                          # who owns this private IP?
awhat 54.210.1.2 --all-regions           # a public IP, in any region of this account
awhat api.example.com                    # what serves this hostname?
awhat sg-0123456789abcdef0               # what uses this security group?
awhat i-0123456789abcdef0 --region eu-west-1 --region us-east-1
awhat arn:aws:lambda:us-east-1:123456789012:function:resize --json
awhat 10.0.3.47 --profile staging        # another account
```

You can paste things as you find them: `https://api.example.com/v1/health`, `54.210.1.2:443` and `10.0.3.47/32` all work.

| Option | Meaning |
| --- | --- |
| `--region REGION` | Region to search. Repeat it to search several. |
| `--all-regions` | Search every region enabled for the account, in parallel. |
| `--profile NAME` | Use a named AWS profile. |
| `--json` | Print the result as JSON. |

ARNs and AWS-issued hostnames carry their own region, so they ignore `--region`.

### A hostname

```text
$ awhat api.example.com
api.example.com · hostname
DNS      54.210.1.2, 54.210.1.3

→ application load balancer prod-api

api.example.com  Route 53 record  A alias · zone example.com · public zone
└─ prod-api  application load balancer  internet-facing · active · prod-api-1234567890.us-east-1.elb.amazonaws.com
   └─ prod-api-tg  target group  HTTP:8080 · instance targets · 1 healthy, 1 unhealthy
      ├─ i-0123456789abcdef0  EC2 instance  api-1 · port 8080 · healthy
      └─ i-0fedcba9876543210  EC2 instance  api-2 · port 8080 · unhealthy · Target.FailedHealthChecks

Account  123456789012
Region   us-east-1
VPC      vpc-0aaa1111bbbb2222c
Subnets  subnet-0aaa1111bbbb2222c, subnet-0ddd3333eeee4444f
Name     prod-api
```

### A security group

```text
$ awhat sg-0123456789abcdef0
sg-0123456789abcdef0 · security group ID

sg-0123456789abcdef0  security group  web · 2 inbound rules · 1 outbound rule
├─ eni-0a1b2c3d4e5f67890  network interface  EC2 instance i-0123456789abcdef0 · 10.0.3.47
└─ eni-0bbbbbbbbbbbbbbbb  network interface  load balancer prod-api · 10.0.1.20

Account  123456789012
Region   us-east-1
VPC      vpc-0aaa1111bbbb2222c
Name     web
```

### A miss

A miss names the regions searched and the identity used, because "not found" usually means "wrong region or wrong account".

```text
$ awhat 10.9.9.9
10.9.9.9 · private IPv4 address

Not found. No network interface in this account holds 10.9.9.9 in us-east-1. It may be in another region or account (try --all-regions or --profile).

Searched as arn:aws:sts::123456789012:assumed-role/readonly/me (account 123456789012).
```

The samples in this file are checked by `tests/test_readme.py` against what the code prints for stubbed AWS responses.

## What it understands

| You pass | awhat does |
| --- | --- |
| IPv4 or IPv6 address | Finds the network interface holding it (private, public and secondary addresses) and identifies the owner: EC2 instance, load balancer, NAT gateway, Lambda function, RDS instance or VPC endpoint. ElastiCache, EFS, Redshift and transit gateway interfaces are named from the interface description without a further lookup. An ECS task interface shows its attachment ID (and the container instance, if it is attached to one), not the task. Unattached Elastic IPs are reported. |
| Hostname | Looks for an A, AAAA or CNAME record in your Route 53 hosted zones, including wildcards (applied by the DNS rules, so not past a closer name that exists) and split public and private zones, and follows the target: alias → load balancer → target groups → targets; CloudFront distribution → origins; plain addresses → network interfaces. With no Route 53 record it traces what your local resolver returns. |
| AWS-issued hostname | Looks up load balancer, CloudFront, RDS instance and cluster, and EC2 names (`ec2-54-210-1-2.compute-1.amazonaws.com`, `ip-10-0-3-47.ec2.internal`, `i-0123456789abcdef0.ec2.internal`). Recognises but does not look up API Gateway, S3 website, VPC endpoint, Elastic Beanstalk, Global Accelerator, RDS Proxy and Aurora custom endpoints. |
| Resource ID | `i-`, `eni-`, `sg-`, `vpc-`, `vol-`, `nat-` and `eipalloc-` show the resource and what is attached to it. `subnet-`, `snap-`, `ami-`, `igw-`, `rtb-`, `acl-`, `vpce-`, `pcx-` and `tgw-` show a one-line summary. |
| ARN | EC2 resources with one of the ID prefixes above, load balancers and target groups, Lambda functions, RDS instances and clusters, S3 buckets, IAM roles and users, DynamoDB tables. For any other ARN it prints what the ARN text says, states that it was not looked up, and exits 4. An ARN in an account other than the one your credentials are for is reported as such, never answered with a same-named local resource. |

Names are not supported: `awhat prod-api` will not find a load balancer called `prod-api`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Found: confirmed by an AWS lookup |
| 1 | Not found in the account and regions searched |
| 2 | Input not recognised, or no region to search |
| 3 | AWS credentials missing or rejected, access denied, or AWS unreachable |
| 4 | Recognised, but awhat has no lookup for it |
| 70 | Internal error (a bug in awhat) |

When a follow-up call fails (target health is denied, say), awhat prints what it found and adds a note naming the call and the reason. When several regions are searched, one that fails is skipped with a note and does not hide a hit in another.

## JSON

`--json` prints one document with the same top-level keys whether the lookup succeeded, missed or failed:

`query`, `kind`, `description`, `found`, `status`, `regions_searched`, `regions_skipped`, `searched_as`, `dns`, `matches`, `notes`, `not_found`, `error`.

`status` is one of `found`, `not_found`, `not_in_account`, `not_looked_up`, or `error` when the lookup could not be completed (the `error` key then says why). Each match has `status`, `subject`, `account`, `region`, `availability_zone`, `vpc`, `subnets`, `name`, `notes` and a `chain` of hops, where every hop has `kind`, `id`, `summary`, `attrs` and `children`. Lists are complete in JSON even where the text view shortens them.

The shape may change before version 1.0.

## IAM permissions

awhat calls only `Describe*`, `List*` and `Get*` operations. It never prints or stores object contents, secrets or parameter values. The AWS-managed `ReadOnlyAccess` policy covers everything; this is the minimal policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AwhatReadOnly",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeAddresses",
        "ec2:DescribeImages",
        "ec2:DescribeInstances",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeNatGateways",
        "ec2:DescribeNetworkAcls",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeRegions",
        "ec2:DescribeRouteTables",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSnapshots",
        "ec2:DescribeSubnets",
        "ec2:DescribeTransitGateways",
        "ec2:DescribeVolumes",
        "ec2:DescribeVpcEndpoints",
        "ec2:DescribeVpcPeeringConnections",
        "ec2:DescribeVpcs",
        "elasticloadbalancing:DescribeInstanceHealth",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
        "route53:ListHostedZones",
        "route53:ListResourceRecordSets",
        "rds:DescribeDBClusters",
        "rds:DescribeDBInstances",
        "lambda:GetFunctionConfiguration",
        "cloudfront:ListDistributions",
        "s3:GetBucketLocation",
        "iam:GetRole",
        "iam:GetUser",
        "dynamodb:DescribeTable"
      ],
      "Resource": "*"
    }
  ]
}
```

- For addresses and hostnames that lead to instances and load balancers, these are enough: `ec2:DescribeNetworkInterfaces`, `ec2:DescribeInstances`, the four `elasticloadbalancing:Describe*` actions and the two `route53:List*` actions. Add `ec2:DescribeRegions` for `--all-regions`.
- `lambda:GetFunctionConfiguration` returns a function's environment variables. awhat ignores them, and you can drop that action if you would rather it never received them.
- After a miss, awhat calls `sts:GetCallerIdentity` to say which account it searched. That call needs no IAM permission.

## Limits

- **One account per run.** awhat searches the account your credentials belong to. In a multi-account organisation, expect "not found" until you pass the right `--profile`.
- **Owners are read from interface descriptions.** AWS records what owns a network interface as free text, such as `ELB app/prod-api/50dc6c495c0c9188`. awhat's patterns for these come from AWS conventions, not from a published contract, and are the part most in need of confirmation against real accounts.
- **Public IPs that are not yours.** awhat does not check AWS's published IP ranges, so it cannot say "this is a CloudFront edge" or "this is EC2 in another account".
- **RDS.** An RDS interface does not name its instance. awhat resolves the endpoint of each instance in the VPC (up to 40) and matches the address, which cannot identify Multi-AZ standbys or RDS Proxy interfaces; it lists the candidates when it cannot tell.
- **Lambda.** Functions with the same subnets and security groups share network interfaces, so the function named is one of possibly several.
- **Containers.** An ECS task address shows the attachment ID, not the task or service. A Kubernetes pod address resolves to the node's interface at best.
- **Security groups** show rule counts and what uses the group, not the rules.
- **DNS.** Only Route 53 zones in the account are read. Records hosted elsewhere are traced through your local resolver. The wildcard lookup depends on Route 53 behaviour that has not been confirmed live; if it misses, awhat falls back to the resolver.
- **Partitions.** Only the standard `aws` partition is supported. GovCloud and China regions are untested.

## How it compares

- **`aws ec2 describe-network-interfaces` and friends** return everything awhat shows, and more detail. awhat saves choosing the filters and chaining the calls.
- **AWS Resource Explorer** searches by name and tag across regions once it is set up, but does not follow an address or hostname to what is behind it.
- **Steampipe, AWS Config aggregators and VPC IPAM** answer "which account owns this address" across an organisation. awhat does not; use those when you do not know the account.

## Compatibility

The test suite passes on macOS with Python 3.9 (boto3 1.28 and 1.42) and Python 3.12 and 3.13 (boto3 1.44), and runs on Linux in CI. Windows is untested; on a terminal that cannot draw box characters, awhat falls back to plain ASCII.

## Contributing

Contributions are welcome, and the most useful one right now is running awhat against a real account and reporting where its answer is wrong. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to report that safely, how to run the tests (no AWS account needed), and where each kind of change goes.

If you find a security problem, please report it privately as described in [SECURITY.md](SECURITY.md) instead of opening a public issue.

## License

[MIT](LICENSE)
