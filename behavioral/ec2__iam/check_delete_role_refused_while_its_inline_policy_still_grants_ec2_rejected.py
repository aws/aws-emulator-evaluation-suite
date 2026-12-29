"""delete-role-refused-while-its-inline-policy-still-grants-ec2-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-role-refused-while-its-inline-policy-still-grants-ec2-rejected"
GROUP = "rejected"
SERVICES = ["ec2", "iam"]

_GRANT_NAME = "sim2real-vpcs-read"
_ACTION = "ec2:DescribeVpcs"
_DRY_RUN_MSG = "Request would have succeeded, but DryRun flag is set."
# Scopes each dry-run read to networks carrying this check's own tag.
_OWN = [{"Name": "tag:sim2real", "Values": [CHECK]}]
_CONFLICT_MSG = "Cannot delete entity, must delete policies first."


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call carries; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return max(5.0, min(cap, left - 60.0))


def _session(ctx, sts, role_arn: str) -> dict:
    """Temporary credentials for the role, retried while a new role's trust is not yet visible."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    delay = 1.0
    for _ in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-delrole")
            c = got["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"the role {role_arn!r} could not be assumed within 10 attempts")


def _authorized(ec2s):
    """The (code, message) DescribeVpcs with DryRun answers: whether the caller may call it."""
    return _refusal(lambda: ec2s.describe_vpcs(DryRun=True, Filters=_OWN))


def _until(ctx, probe, done, what: str, cap: float = 180.0):
    """Repeat ``probe`` until ``done(result)``; raises naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + _budget(ctx, cap)
    delay = 1.0
    while True:
        result = probe()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last result {result!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _outcome(fn):
    """('ok', value) or ('error', code, message), so a poll can wait on either."""
    try:
        return ("ok", fn())
    except ClientError as exc:
        return ("error", exc.response["Error"]["Code"], exc.response["Error"]["Message"])


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteRole is refused with DeleteConflict while an inline policy is embedded, and the
    refused delete leaves that policy granting the role's EC2 calls; once DeleteRolePolicy removes
    it, EC2 denies the same session and the identical DeleteRole succeeds.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteRole.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-xsvc-delrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    created = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = created["Arn"]
    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of an unexpected form: {role_arn!r}")

    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": _ACTION, "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName=_GRANT_NAME, PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_GRANT_NAME), "NoSuchEntity"))

    creds = _session(ctx, sts, role_arn)
    ec2s = ctx.client("ec2", creds=creds)
    caller = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
    assert re.fullmatch(
        rf"arn:aws[\w-]*:sts::{ctx.account}:assumed-role/{re.escape(role)}/sim2real-delrole",
        caller), f"the session does not sign as the assumed role: {caller!r}"

    # A new inline policy reaches EC2 after a propagation delay with no readable signal.
    first = _until(ctx, lambda: _authorized(ec2s), lambda r: r[0] == "DryRunOperation",
                   f"{_ACTION} to be allowed for the role session")
    assert first == ("DryRunOperation", _DRY_RUN_MSG), (
        f"the granted session's dry run answered {first!r}")

    code, msg = _refusal(lambda: iam.delete_role(RoleName=role))
    assert (code, msg) == ("DeleteConflict", _CONFLICT_MSG), (
        f"DeleteRole with an inline policy embedded answered {(code, msg)!r}, expected "
        f"{('DeleteConflict', _CONFLICT_MSG)!r}")

    kept = iam.get_role(RoleName=role)["Role"]
    assert kept["Arn"] == role_arn, f"the refused delete changed the role: {kept['Arn']!r}"
    listed = iam.list_role_policies(RoleName=role)["PolicyNames"]
    assert listed == [_GRANT_NAME], f"after the refused delete the inline policies are {listed!r}"
    still = _authorized(ec2s)
    assert still == ("DryRunOperation", _DRY_RUN_MSG), (
        f"after the refused delete the session's dry run answered {still!r}")

    iam.delete_role_policy(RoleName=role, PolicyName=_GRANT_NAME)
    action = _ACTION.split(":", 1)[1]
    denied = _until(ctx, lambda: _authorized(ec2s), lambda r: r[0] != "DryRunOperation",
                    f"{_ACTION} to be denied once the policy is gone", cap=300.0)
    want_head = (f"You are not authorized to perform this operation. User: {caller} is not "
                 f"authorized to perform: ec2:{action} because no identity-based policy allows "
                 f"the ec2:{action} action. Go to ")
    assert denied[0] == "UnauthorizedOperation", (
        f"with the inline policy deleted the session's call answered {denied!r}")
    # The message ends in a per-request authorization id, also linked in the middle.
    auth_id = denied[1].rsplit(" ", 1)[-1]
    assert re.fullmatch(r"[a-z0-9]{8,64}", auth_id), f"unexpected authorization id {auth_id!r}"
    want_tail = (" for complete details, or call the GetRequestAuthorizationDetails API with the "
                 f"following authorization id: {auth_id}")
    assert denied[1].startswith(want_head) and denied[1].endswith(want_tail), (
        f"the denial message was {denied[1]!r}, expected {want_head!r} ... {want_tail!r}")

    iam.delete_role(RoleName=role)
    gone = _until(ctx, lambda: _outcome(lambda: iam.get_role(RoleName=role)),
                  lambda r: r[0] == "error", "the deleted role to read as absent", cap=60.0)
    assert gone[1:] == ("NoSuchEntity", f"The role with name {role} cannot be found."), (
        f"reading the deleted role answered {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
