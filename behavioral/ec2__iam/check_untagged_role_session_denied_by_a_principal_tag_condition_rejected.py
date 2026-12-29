"""untagged-role-session-denied-by-a-principal-tag-condition-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untagged-role-session-denied-by-a-principal-tag-condition-rejected"
GROUP = "rejected"
SERVICES = ["ec2", "iam"]

_TEAM_KEY = "sim2real-team"
_TEAM = "blue"
_POLICY = "sim2real-team-gate"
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


def _answer(fn) -> tuple[str, str]:
    """The (code, message) a dry run is refused with; a call that returns raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a DryRun request returned a result instead of an error: {got!r}")


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return max(5.0, min(cap, left - 60.0))


def _assume(ctx, sts, role_arn: str, session: str) -> dict:
    """Fresh credentials for the role, retried while a new role's trust is not yet visible."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    delay = 1.0
    for _ in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"the role {role_arn!r} could not be assumed within 10 attempts")


def _fresh_verdict(ctx, sts, role_arn: str, want: str, what: str) -> tuple[str, str, str]:
    """Assume a new session and dry-run DescribeVpcs until it answers ``want``, at most 12 times.

    Returns (code, message, caller ARN). Tag and policy changes reach new sessions with a delay.
    """
    deadline = time.monotonic() + _budget(ctx, 300.0)
    delay = 2.0
    last = None
    for n in range(12):
        creds = _assume(ctx, sts, role_arn, f"sim2real-team-{n}")
        ec2s = ctx.client("ec2", creds=creds)
        code, msg = _answer(lambda: ec2s.describe_vpcs(DryRun=True, Filters=_OWN))
        last = (code, msg)
        if code == want:
            caller = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
            return code, msg, caller
        if time.monotonic() > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)
    raise AssertionError(f"timed out waiting for {what}; last answer {last!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role's own tag satisfies an aws:PrincipalTag condition for its sessions' EC2 calls;
    after UntagRole a new session is denied ec2:DescribeVpcs, and re-tagging restores access.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-xsvc-ptag-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": _TEAM_KEY, "Value": _TEAM}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of an unexpected form: {role_arn!r}")

    gate = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "ec2:DescribeVpcs", "Resource": "*",
        "Condition": {"StringEquals": {f"aws:PrincipalTag/{_TEAM_KEY}": _TEAM}}}]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps(gate))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"))

    allowed = _fresh_verdict(ctx, sts, role_arn, "DryRunOperation",
                             "a session of the tagged role to be allowed")
    assert allowed[:2] == ("DryRunOperation", _DRY_RUN_MSG), (
        f"a session of the tagged role dry-ran as {allowed[:2]!r}")

    iam.untag_role(RoleName=role, TagKeys=[_TEAM_KEY])
    code, msg, caller = _fresh_verdict(ctx, sts, role_arn, "UnauthorizedOperation",
                                       "a session of the untagged role to be denied")
    assert re.fullmatch(
        rf"arn:aws[\w-]*:sts::{ctx.account}:assumed-role/{re.escape(role)}/sim2real-team-\d+",
        caller), f"the denied session does not sign as the role: {caller!r}"
    head = (f"You are not authorized to perform this operation. User: {caller} is not authorized "
            f"to perform: ec2:DescribeVpcs because no identity-based policy allows the "
            f"ec2:DescribeVpcs action. Go to ")
    # The message ends in a per-request authorization id, also linked in the middle.
    auth_id = msg.rsplit(" ", 1)[-1]
    assert re.fullmatch(r"[a-z0-9]{8,64}", auth_id), f"unexpected authorization id {auth_id!r}"
    tail = (" for complete details, or call the GetRequestAuthorizationDetails API with the "
            f"following authorization id: {auth_id}")
    assert msg.startswith(head) and msg.endswith(tail), (
        f"the untagged session's denial was {msg!r}, expected {head!r} ... {tail!r}")

    iam.tag_role(RoleName=role, Tags=[{"Key": _TEAM_KEY, "Value": _TEAM}])
    restored = _fresh_verdict(ctx, sts, role_arn, "DryRunOperation",
                              "a session of the re-tagged role to be allowed again")
    assert restored[:2] == ("DryRunOperation", _DRY_RUN_MSG), (
        f"a session of the re-tagged role dry-ran as {restored[:2]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
