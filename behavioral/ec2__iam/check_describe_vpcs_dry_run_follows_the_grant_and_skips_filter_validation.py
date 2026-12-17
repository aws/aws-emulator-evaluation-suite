"""describe-vpcs-dry-run-follows-the-grant-and-skips-filter-validation."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-vpcs-dry-run-follows-the-grant-and-skips-filter-validation"
GROUP = "precedence"
SERVICES = ["ec2", "iam"]

_UNKNOWN = "vpc-cidr"
_DRY_RUN = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
#: What follows the denial sentence: a console link and the request's authorization id.
_TAIL = re.compile(r" Go to (?P<url>https://\S+) for complete details, or call the "
                   r"GetRequestAuthorizationDetails API with the following authorization id: "
                   r"(?P<id>[0-9a-z]+)")
#: A fresh grant exposes no readiness signal, so its first use is retried within this bound.
_GRANT_S = 300.0


def _teardown(undo, *not_found: str):
    """Cleanup that re-raises a failed ``undo`` unless its code is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _answer(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; DescribeVpcs succeeding raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected an error answer, DescribeVpcs returned {out!r}")


def _role_session(sts, arn: str) -> tuple[dict, str]:
    """Credentials and session ARN for the check's role, retried while its trust propagates."""
    for n in range(10):
        try:
            got = sts.assume_role(RoleArn=arn, RoleSessionName="dry-runner")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or n == 9:
                raise
            time.sleep(min(2.0 * 2 ** n, 20.0))
            continue
        c = got["Credentials"]
        return ({"aws_access_key_id": c["AccessKeyId"],
                 "aws_secret_access_key": c["SecretAccessKey"],
                 "aws_session_token": c["SessionToken"]}, got["AssumedRoleUser"]["Arn"])
    raise AssertionError("the role was never assumable")


@tags("axis:precedence", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeVpcs with DryRun answers from the caller's grant alone: a role without the action
    is refused, and once granted the same dry run with an unknown filter answers DryRunOperation.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/CommonParameters.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    role = ctx.unique_name("sim2real-xsvc-dryrun-")[:64]
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    creds, session = _role_session(sts, arn)
    caller = ctx.client("ec2", creds=creds)
    unknown = [{"Name": _UNKNOWN, "Values": ["10.0.0.0/16"]}]

    before = _answer(lambda: caller.describe_vpcs(DryRun=True, Filters=unknown))
    denial = (f"You are not authorized to perform this operation. User: {session} is not "
              f"authorized to perform: ec2:DescribeVpcs because no identity-based policy allows "
              f"the ec2:DescribeVpcs action.")
    parts = _TAIL.fullmatch(before[1][len(denial):]) if before[1].startswith(denial) else None
    assert parts is not None, f"the ungranted dry run answered {before!r}"
    expected = (
        "UnauthorizedOperation",
        f"{denial} Go to {parts['url']} for complete details, or call the "
        f"GetRequestAuthorizationDetails API with the following authorization id: {parts['id']}",
    )
    assert before == expected, f"a dry run by a role with no grant answered {before!r}"

    iam.put_role_policy(RoleName=role, PolicyName="describe-vpcs", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ec2:DescribeVpcs", "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe-vpcs"), "NoSuchEntity"))

    # The grant reaches the session at some point; the dry run with the unknown filter is the probe.
    deadline = time.monotonic() + min(_GRANT_S, (ctx.time_left() or 600.0) / 2)
    pause = 2.0
    while True:
        dry = _answer(lambda: caller.describe_vpcs(DryRun=True, Filters=unknown))
        if dry[0] != "UnauthorizedOperation" or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert dry == _DRY_RUN, f"the granted dry run with filter {_UNKNOWN!r} answered {dry!r}"

    real = _answer(lambda: caller.describe_vpcs(Filters=unknown))
    want = ("InvalidParameterValue", f"The filter '{_UNKNOWN}' is invalid")
    assert real == want, f"the same request without DryRun: expected {want!r}, got {real!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
