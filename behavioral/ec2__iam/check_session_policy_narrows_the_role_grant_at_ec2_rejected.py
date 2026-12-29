"""session-policy-narrows-the-role-grant-at-ec2-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-policy-narrows-the-role-grant-at-ec2-rejected"
GROUP = "rejected"
SERVICES = ["ec2", "iam"]

_POLICY = "sim2real-network-reads"
_DRY_RUN_MSG = "Request would have succeeded, but DryRun flag is set."
# Scopes each dry-run read to networks carrying this check's own tag.
_OWN = [{"Name": "tag:sim2real", "Values": [CHECK]}]


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _verdict(fn) -> tuple[str, str]:
    """The (code, message) a DryRun request answers with; returning a result raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a DryRun request returned a result instead of an error: {got!r}")


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return max(5.0, min(cap, left - 60.0))


def _creds(ctx, sts, role_arn: str, session: str, **extra) -> dict:
    """Credentials for a session of the role, retried while a new role's trust is not visible."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    delay = 1.0
    for _ in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session, **extra)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"the role {role_arn!r} could not be assumed within 10 attempts")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A session policy passed to AssumeRole narrows what the role's inline policy grants at EC2:
    the session may call only the action both allow, and the other is denied naming the session
    policy, while a session of the same role without one is allowed both.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-xsvc-sesspol-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of an unexpected form: {role_arn!r}")
    both = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["ec2:DescribeVpcs", "ec2:DescribeSubnets"],
        "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps(both))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"))

    plain = ctx.client("ec2", creds=_creds(ctx, sts, role_arn, "sim2real-plain"))
    # The new inline policy reaches EC2 after a propagation delay that no read reports.
    deadline = time.monotonic() + _budget(ctx, 240.0)
    delay = 2.0
    for _ in range(20):
        subnets = _verdict(lambda: plain.describe_subnets(DryRun=True, Filters=_OWN))
        if subnets[0] != "UnauthorizedOperation" or time.monotonic() > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    assert subnets == ("DryRunOperation", _DRY_RUN_MSG), (
        f"a session without a session policy dry-ran DescribeSubnets as {subnets!r}")
    vpcs = _verdict(lambda: plain.describe_vpcs(DryRun=True, Filters=_OWN))
    assert vpcs == ("DryRunOperation", _DRY_RUN_MSG), (
        f"a session without a session policy dry-ran DescribeVpcs as {vpcs!r}")

    narrow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "ec2:DescribeVpcs", "Resource": "*"}]}
    scoped_creds = _creds(ctx, sts, role_arn, "sim2real-scoped", Policy=json.dumps(narrow))
    scoped = ctx.client("ec2", creds=scoped_creds)
    caller = ctx.client("sts", creds=scoped_creds).get_caller_identity()["Arn"]
    assert re.fullmatch(
        rf"arn:aws[\w-]*:sts::{ctx.account}:assumed-role/{re.escape(role)}/sim2real-scoped",
        caller), f"the scoped session does not sign as the role: {caller!r}"

    kept = _verdict(lambda: scoped.describe_vpcs(DryRun=True, Filters=_OWN))
    assert kept == ("DryRunOperation", _DRY_RUN_MSG), (
        f"the scoped session dry-ran DescribeVpcs, which both policies allow, as {kept!r}")
    code, msg = _verdict(lambda: scoped.describe_subnets(DryRun=True, Filters=_OWN))
    head = (f"You are not authorized to perform this operation. User: {caller} is not authorized "
            f"to perform: ec2:DescribeSubnets because no session policy allows the "
            f"ec2:DescribeSubnets action. Go to ")
    # The message ends in a per-request authorization id, also linked in the middle.
    auth_id = msg.rsplit(" ", 1)[-1]
    tail = (" for complete details, or call the GetRequestAuthorizationDetails API with the "
            f"following authorization id: {auth_id}")
    assert code == "UnauthorizedOperation" and msg.startswith(head) and msg.endswith(tail), (
        f"the scoped session dry-ran DescribeSubnets as {(code, msg)!r}, expected "
        f"UnauthorizedOperation {head!r} ... {tail!r}")
    assert re.fullmatch(r"[a-z0-9]{8,64}", auth_id), f"unexpected authorization id {auth_id!r}"

    again = _verdict(lambda: plain.describe_subnets(DryRun=True, Filters=_OWN))
    assert again == ("DryRunOperation", _DRY_RUN_MSG), (
        f"beside the scoped refusal, the unscoped session dry-ran DescribeSubnets as {again!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
