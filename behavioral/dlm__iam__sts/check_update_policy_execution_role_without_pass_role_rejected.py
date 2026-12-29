"""update-policy-execution-role-without-pass-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-policy-execution-role-without-pass-role-rejected"
GROUP = "permissions"
SERVICES = ["dlm", "iam", "sts"]

_EBS_ACTIONS = [
    "ec2:CreateSnapshot",
    "ec2:CreateSnapshots",
    "ec2:DeleteSnapshot",
    "ec2:DescribeInstances",
    "ec2:DescribeVolumes",
    "ec2:DescribeSnapshots",
    "ec2:CreateTags",
]


def _ignore_not_found(undo, *codes: str):
    """Cleanup calling ``undo``; an error other than the named not-found codes propagates."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _service_role(ctx, iam, name: str) -> str:
    """A role DLM may assume, allowed the EBS snapshot actions a snapshot policy uses."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "dlm.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_not_found(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    _put_inline(ctx, iam, name, "ebs", {"Effect": "Allow", "Action": _EBS_ACTIONS, "Resource": "*"})
    return arn


def _put_inline(ctx, iam, role: str, name: str, statement: dict) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=name, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [statement]}))
    ctx.on_cleanup(_ignore_not_found(
        lambda r=role, n=name: iam.delete_role_policy(RoleName=r, PolicyName=n), "NoSuchEntity"))


def _signed_as(ctx, role_arn: str):
    """A DLM client for a fresh session of ``role_arn``, retried while its trust reaches STS."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="dlm-policy-editor")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 12))
    creds = {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
             "aws_session_token": c["SessionToken"]}
    return ctx.client("dlm", creds=creds), ctx.client("sts", creds=creds)


def _until_not(fn, refusal: tuple[str, str]):
    """``fn()`` retried while it answers exactly ``refusal``, as a new grant propagates."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message", "")) != refusal or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 30))
    raise AssertionError("unreachable")


def _read_until(read, done, what: str):
    """``read()`` repeated every 2 s, at most 15 times, until ``done`` holds for its value."""
    seen = None
    for _ in range(15):
        seen = read()
        if done(seen):
            return seen
        time.sleep(2)
    raise AssertionError(f"{what} never settled; last read {seen!r}")


def _until_code_clears(fn, code: str):
    """``fn()`` retried while it answers ``code``, as a role created moments ago reaches DLM."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 7:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {out!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateLifecyclePolicy switching ExecutionRoleArn to a role the caller cannot iam:PassRole is
    refused and the stored role stays the old one; after PassRole on the new role the update lands.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/dlm-prerequisites.html
    """
    iam = ctx.client("iam")
    dlm = ctx.client("dlm")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    first_name = ctx.unique_name("sim2real-xsvc-dlmfirst")[:64]
    first_arn = _service_role(ctx, iam, first_name)
    second_name = ctx.unique_name("sim2real-xsvc-dlmsecond")[:64]
    second_arn = _service_role(ctx, iam, second_name)
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(second_name)}",
                        second_arn), f"role ARN has an unexpected form: {second_arn!r}"

    editor_name = ctx.unique_name("sim2real-xsvc-dlmeditor")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    editor_arn = iam.create_role(RoleName=editor_name, AssumeRolePolicyDocument=json.dumps(trust),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_not_found(lambda: iam.delete_role(RoleName=editor_name), "NoSuchEntity"))
    _put_inline(ctx, iam, editor_name, "edit", {
        "Effect": "Allow", "Action": ["dlm:UpdateLifecyclePolicy", "dlm:GetLifecyclePolicy"],
        "Resource": "*"})

    policy_id = _until_code_clears(lambda: dlm.create_lifecycle_policy(
        ExecutionRoleArn=first_arn,
        Description="sim2real snapshot policy role switch",
        State="DISABLED",
        Tags={"sim2real": CHECK},
        PolicyDetails={
            "PolicyType": "EBS_SNAPSHOT_MANAGEMENT",
            "ResourceTypes": ["VOLUME"],
            "TargetTags": [{"Key": "sim2real-dlm-target", "Value": ctx.unique_name("sw")}],
            "Schedules": [{
                "Name": "twice-daily",
                "CreateRule": {"Interval": 12, "IntervalUnit": "HOURS", "Times": ["05:15"]},
                "RetainRule": {"Count": 3},
            }],
        },
    ), "InvalidRequestException")["PolicyId"]
    ctx.on_cleanup(_ignore_not_found(lambda: dlm.delete_lifecycle_policy(PolicyId=policy_id),
                                     "ResourceNotFoundException"))
    assert re.fullmatch(r"policy-[a-f0-9]+", policy_id), f"PolicyId {policy_id!r}"

    editor, editor_sts = _signed_as(ctx, editor_arn)
    session_arn = editor_sts.get_caller_identity()["Arn"]
    assert session_arn.startswith(f"arn:{partition}:sts::{ctx.account}:assumed-role/{editor_name}/"), (
        f"assumed session ARN has an unexpected form: {session_arn!r}")

    # Control: the editor may change a field that passes no role.
    for attempt in range(10):
        try:
            editor.update_lifecycle_policy(PolicyId=policy_id, Description="sim2real edited by editor")
            break
        except ClientError as exc:
            # The editor's new inline policy may not be enforced yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20))
    stored = _read_until(lambda: dlm.get_lifecycle_policy(PolicyId=policy_id)["Policy"],
                         lambda p: p["Description"] == "sim2real edited by editor", "the edited description")
    assert (stored["Description"], stored["ExecutionRoleArn"]) == ("sim2real edited by editor", first_arn), (
        f"after the control update (description, role) {(stored['Description'], stored['ExecutionRoleArn'])!r}")

    # Break one thing: the new role is one the editor holds no iam:PassRole on.
    got = _refusal(lambda: editor.update_lifecycle_policy(PolicyId=policy_id, ExecutionRoleArn=second_arn))
    expected = ("AccessDeniedException",
                f"User: {session_arn} is not authorized to perform: iam:PassRole on resource: "
                f"{second_arn} because no identity-based policy allows the iam:PassRole action")
    assert got == expected, f"refusal {got!r}, expected {expected!r}"
    kept = dlm.get_lifecycle_policy(PolicyId=policy_id)["Policy"]["ExecutionRoleArn"]
    assert kept == first_arn, f"the refused update still changed the role to {kept!r}"

    _put_inline(ctx, iam, editor_name, "pass-second", {
        "Effect": "Allow", "Action": "iam:PassRole", "Resource": second_arn})
    # Each try signs a new session, as a just-granted inline policy takes a while to be enforced.
    _until_not(lambda: _signed_as(ctx, editor_arn)[0].update_lifecycle_policy(
        PolicyId=policy_id, ExecutionRoleArn=second_arn), got)
    switched = _read_until(lambda: dlm.get_lifecycle_policy(PolicyId=policy_id)["Policy"],
                           lambda p: p["ExecutionRoleArn"] != first_arn, "the switched role")
    assert (switched["ExecutionRoleArn"], switched["State"]) == (second_arn, "DISABLED"), (
        f"after the granted update (role, state) {(switched['ExecutionRoleArn'], switched['State'])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
