"""create-policy-execution-role-without-pass-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-execution-role-without-pass-role-rejected"
GROUP = "permissions"
SERVICES = ["dlm", "iam", "sts"]

_DLM_PRINCIPAL = "dlm.amazonaws.com"
_SNAPSHOT_ACTIONS = [
    "ec2:CreateSnapshot",
    "ec2:CreateSnapshots",
    "ec2:DeleteSnapshot",
    "ec2:DescribeInstances",
    "ec2:DescribeVolumes",
    "ec2:DescribeSnapshots",
    "ec2:CreateTags",
]
_CALLER_ACTIONS = [
    "dlm:CreateLifecyclePolicy",
    "dlm:GetLifecyclePolicy",
    "dlm:GetLifecyclePolicies",
    "dlm:DeleteLifecyclePolicy",
    "dlm:TagResource",
]


def _gone_ok(undo, *codes: str):
    """Cleanup calling ``undo``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _new_role(ctx, iam, name: str, principal: dict) -> str:
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _inline(ctx, iam, role: str, policy: str, statement: dict) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [statement]}))
    ctx.on_cleanup(_gone_ok(
        lambda r=role, p=policy: iam.delete_role_policy(RoleName=r, PolicyName=p), "NoSuchEntity"))


def _session(ctx, role_arn: str) -> dict:
    """Credentials of ``role_arn``, retried while its new trust policy reaches STS."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="dlm-policy-author")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 12))
    c = got["Credentials"]
    return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {out!r}")


def _own_policy_ids(dlm, tag: str) -> list[str]:
    """Ids of the policies targeting ``tag`` (``key=value``); none is an empty list."""
    try:
        found = dlm.get_lifecycle_policies(TargetTags=[tag])["Policies"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return []
    return [p["PolicyId"] for p in found]


def _purge_own(dlm, tag: str) -> None:
    for pid in _own_policy_ids(dlm, tag):
        _gone_ok(lambda p=pid: dlm.delete_lifecycle_policy(PolicyId=p), "ResourceNotFoundException")()


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateLifecyclePolicy by a principal without iam:PassRole on the execution role is refused
    and creates nothing; once PassRole on that role is granted the same request succeeds.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/dlm-prerequisites.html
    """
    iam = ctx.client("iam")
    dlm = ctx.client("dlm")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    exec_name = ctx.unique_name("sim2real-xsvc-dlmexec")[:64]
    exec_arn = _new_role(ctx, iam, exec_name, {"Service": _DLM_PRINCIPAL})
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(exec_name)}",
                        exec_arn), f"execution role ARN has an unexpected form: {exec_arn!r}"
    _inline(ctx, iam, exec_name, "snapshots", {
        "Effect": "Allow", "Action": _SNAPSHOT_ACTIONS, "Resource": "*"})

    caller_name = ctx.unique_name("sim2real-xsvc-dlmauthor")[:64]
    caller_arn = _new_role(ctx, iam, caller_name,
                           {"AWS": f"arn:{partition}:iam::{ctx.account}:root"})
    _inline(ctx, iam, caller_name, "dlm", {
        "Effect": "Allow", "Action": _CALLER_ACTIONS, "Resource": "*"})

    target_key = "sim2real-dlm-target"
    target_value = ctx.unique_name("pr")
    target_tag = f"{target_key}={target_value}"
    # Whatever the caller manages to create is found by its unique target tag.
    ctx.on_cleanup(lambda: _purge_own(dlm, target_tag))

    creds = _session(ctx, caller_arn)
    author = ctx.client("dlm", creds=creds)
    session_arn = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
    assert session_arn.startswith(f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller_name}/"), (
        f"assumed session ARN has an unexpected form: {session_arn!r}")

    request = {
        "ExecutionRoleArn": exec_arn,
        "Description": "sim2real snapshot policy pass role",
        "State": "DISABLED",
        "Tags": {"sim2real": CHECK},
        "PolicyDetails": {
            "PolicyType": "EBS_SNAPSHOT_MANAGEMENT",
            "ResourceTypes": ["VOLUME"],
            "TargetTags": [{"Key": target_key, "Value": target_value}],
            "Schedules": [{
                "Name": "daily",
                "CreateRule": {"Interval": 24, "IntervalUnit": "HOURS", "Times": ["03:00"]},
                "RetainRule": {"Count": 1},
            }],
        },
    }

    # The caller holds every dlm permission it uses, but no iam:PassRole on the execution role.
    code, message = _refused(lambda: author.create_lifecycle_policy(**request))
    expected = ("AccessDeniedException",
                f"User: {session_arn} is not authorized to perform: iam:PassRole on resource: "
                f"{exec_arn} because no identity-based policy allows the iam:PassRole action")
    assert (code, message) == expected, f"refusal {(code, message)!r}, expected {expected!r}"
    # The filtered listing can lag a create, so it must stay empty across the whole window the
    # successful create below is given to show up in it.
    for _ in range(10):
        absent = _own_policy_ids(dlm, target_tag)
        assert absent == [], f"the refused create still left a policy targeting the tag: {absent!r}"
        time.sleep(2)

    _inline(ctx, iam, caller_name, "pass-execution-role", {
        "Effect": "Allow", "Action": "iam:PassRole", "Resource": exec_arn})

    policy_id = None
    for attempt in range(10):
        # A just-granted inline policy takes a while to be enforced; each try signs a new session.
        granted = ctx.client("dlm", creds=_session(ctx, caller_arn))
        try:
            policy_id = granted.create_lifecycle_policy(**request)["PolicyId"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message", "")) != (code, message) or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 30))
    ctx.on_cleanup(_gone_ok(lambda p=policy_id: dlm.delete_lifecycle_policy(PolicyId=p),
                            "ResourceNotFoundException"))
    assert re.fullmatch(r"policy-[a-f0-9]+", policy_id or ""), f"PolicyId {policy_id!r}"

    stored = dlm.get_lifecycle_policy(PolicyId=policy_id)["Policy"]
    seen = (stored["ExecutionRoleArn"], stored["State"],
            stored["PolicyDetails"]["TargetTags"])
    want = (exec_arn, "DISABLED", [{"Key": target_key, "Value": target_value}])
    assert seen == want, f"stored policy (role, state, target tags) {seen!r}, expected {want!r}"
    listed: list[str] = []
    for _ in range(10):  # the filtered listing may show a new policy a little later
        listed = _own_policy_ids(dlm, target_tag)
        if listed:
            break
        time.sleep(2)
    assert listed == [policy_id], f"policies targeting the tag {listed!r}, expected [{policy_id!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
