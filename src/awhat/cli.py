"""Command line entry point: `awhat <thing>`."""

from __future__ import annotations

import argparse
import os
import sys
from typing import Any, Callable, Optional, Sequence, TextIO

from . import __version__
from .classify import ARN, HOSTNAME, IPV4, IPV6, RESOURCE_ID, Target, classify
from .errors import (
    EXIT_AWS,
    EXIT_INTERNAL,
    EXIT_NOT_FOUND,
    EXIT_NOT_LOOKED_UP,
    EXIT_OK,
    AwhatError,
    MissingCredentials,
    UsageError,
)
from .model import FOUND, NOT_FOUND, NOT_IN_ACCOUNT, NOT_LOOKED_UP, Report
from .render import render_json, render_text

DESCRIPTION = """\
What is this thing? Pass an IP address, a hostname, an ARN or an AWS resource ID
and awhat prints what it is, which account, region and VPC it lives in, and
what sits behind it. It only calls read-only Describe, List and Get APIs.
"""

EXAMPLES = """\
examples:
  awhat 10.0.3.47
  awhat api.example.com
  awhat sg-0123456789abcdef0 --region eu-west-1
  awhat i-0123456789abcdef0 --all-regions
  awhat arn:aws:lambda:us-east-1:123456789012:function:resize --json

exit codes:
  0   found
  1   not found in the account and regions searched
  2   input not recognised, or no region to search
  3   AWS credentials missing or rejected, access denied, or AWS unreachable
  4   recognised, but awhat has no lookup for it
  70  internal error (a bug in awhat)
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="awhat",
        description=DESCRIPTION,
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("thing", help="an IP address, hostname, ARN or resource ID (i-, sg-, eni-, vpc-, ...)")
    parser.add_argument(
        "--region",
        action="append",
        default=[],
        metavar="REGION",
        help="region to search; repeat for several (default: AWS_REGION, AWS_DEFAULT_REGION or your profile's region)",
    )
    parser.add_argument("--all-regions", action="store_true", help="search every region enabled for the account")
    parser.add_argument("--profile", metavar="NAME", help="AWS profile to use (default: the usual credential chain)")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--version", action="version", version=f"awhat {__version__}")
    return parser


def make_context(args: argparse.Namespace) -> Any:
    """Build the real AWS context. Imported lazily so `--help` stays instant."""
    import boto3
    from botocore.exceptions import BotoCoreError, ProfileNotFound

    from .context import AwsContext

    try:
        # boto3 reads AWS_DEFAULT_REGION but not AWS_REGION; the AWS CLI reads both.
        session = boto3.Session(profile_name=args.profile, region_name=os.environ.get("AWS_REGION") or None)
    except ProfileNotFound:
        name = args.profile or os.environ.get("AWS_PROFILE") or os.environ.get("AWS_DEFAULT_PROFILE")
        source = "" if args.profile else " (from the AWS_PROFILE environment variable)"
        raise MissingCredentials(
            f"AWS profile '{name}'{source} does not exist.",
            hint="Check the name with `aws configure list-profiles`.",
        )
    except BotoCoreError as exc:
        raise MissingCredentials(f"Could not load AWS configuration: {exc}")
    return AwsContext(session=session, regions=args.region, all_regions=args.all_regions, profile=args.profile)


def resolve(ctx: Any, target: Target) -> Report:
    """Send a classified target to its resolver."""
    if target.kind in (IPV4, IPV6):
        from .ip import resolve_ip

        return resolve_ip(ctx, target)
    if target.kind == HOSTNAME:
        from .hostname import resolve_hostname

        return resolve_hostname(ctx, target)
    if target.kind == ARN:
        from .arn import resolve_arn

        return resolve_arn(ctx, target)
    if target.kind == RESOURCE_ID:
        from .resource_id import resolve_resource_id

        return resolve_resource_id(ctx, target)
    raise UsageError(target.problem or "Could not tell what that is.")


def exit_code_for(report: Report) -> int:
    if report.status == FOUND:
        return EXIT_OK
    if report.status == NOT_LOOKED_UP:
        return EXIT_NOT_LOOKED_UP
    return EXIT_NOT_FOUND


def _can_draw(stream: TextIO) -> bool:
    encoding = getattr(stream, "encoding", None) or "utf-8"
    try:
        "└─│·…→".encode(encoding)
    except (UnicodeError, LookupError):
        return False
    return True


def _emit(text: str, stream: TextIO) -> None:
    """Write output; a closed pipe (`awhat ... | head`) is not an error."""
    try:
        try:
            stream.write(text)
        except UnicodeEncodeError:
            # A tag or name the terminal's encoding cannot show: escape it.
            encoding = getattr(stream, "encoding", None) or "ascii"
            stream.write(text.encode(encoding, "backslashreplace").decode(encoding))
        stream.flush()
    except BrokenPipeError:
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())
        except (OSError, ValueError, AttributeError):
            pass


def _fail(error: AwhatError, target: Target, as_json: bool, stdout: TextIO, stderr: TextIO) -> int:
    if as_json:
        # Same top-level keys as a successful result, so scripts can rely on them.
        report = Report(target.raw, target.kind, target.description)
        _emit(render_json(report, {"kind": error.kind, "message": str(error), "hint": error.hint}), stdout)
    else:
        _emit(f"awhat: {error}\n" + (f"  {error.hint}\n" if error.hint else ""), stderr)
    return error.exit_code


def main(
    argv: Optional[Sequence[str]] = None,
    context_factory: Optional[Callable[[argparse.Namespace], Any]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    args = build_parser().parse_args(argv)
    target = classify(args.thing)
    try:
        if target.problem:
            raise UsageError(target.problem)
        ctx = (context_factory or make_context)(args)
        report = resolve(ctx, target)
        if report.status in (NOT_FOUND, NOT_IN_ACCOUNT):
            report.searched_as = ctx.caller()
    except AwhatError as error:
        return _fail(error, target, args.json, stdout, stderr)
    except KeyboardInterrupt:
        _emit("awhat: interrupted\n", stderr)
        return 130
    except Exception as exc:
        from botocore.exceptions import BotoCoreError, ClientError

        if isinstance(exc, ClientError):
            detail = exc.response.get("Error", {})
            error = AwhatError(f"AWS returned an error: {detail.get('Code')}: {detail.get('Message')}")
            error.kind = "aws_error"
            error.exit_code = EXIT_AWS
        elif isinstance(exc, BotoCoreError):
            error = AwhatError(f"AWS request failed: {exc}")
            error.kind = "aws_error"
            error.exit_code = EXIT_AWS
        else:
            error = AwhatError(
                f"internal error: {type(exc).__name__}: {exc}",
                hint="This is a bug in awhat. Please report it with the command you ran.",
            )
            error.kind = "internal"
            error.exit_code = EXIT_INTERNAL
        return _fail(error, target, args.json, stdout, stderr)

    if args.json:
        _emit(render_json(report), stdout)
    else:
        _emit(render_text(report, ascii_only=not _can_draw(stdout)), stdout)
    return exit_code_for(report)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
