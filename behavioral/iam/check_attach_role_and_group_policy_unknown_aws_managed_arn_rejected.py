"""attach-role-and-group-policy-unknown-aws-managed-arn-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-role-and-group-policy-unknown-aws-managed-arn-rejected"
GROUP = "managed-policies"
SERVICES = ["iam"]

_ABSENT_NAME = "Sim2realNoSuchManagedPolicy"
_REAL_NAME = "AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the named already-gone error codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _error(fn):
    """(code, message) of the refused call; an unexpected success is a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded with {result!r}")


def _role_attached(iam, role: str) -> set[str]:
    return {
        p["PolicyArn"]
        for page in iam.get_paginator("list_attached_role_policies").paginate(RoleName=role)
        for p in page["AttachedPolicies"]
    }


def _group_attached(iam, group: str) -> set[str]:
    return {
        p["PolicyArn"]
        for page in iam.get_paginator("list_attached_group_policies").paginate(GroupName=group)
        for p in page["AttachedPolicies"]
    }


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c5",
    "concern:negative-classes",
    "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
    "plane:control",
)
def run(ctx) -> None:
    """AttachRolePolicy and AttachGroupPolicy refuse an aws-namespace ARN naming no policy, and a
    real policy's ARN under the wrong path, with NoSuchEntity, attaching nothing; the same policy
    under its own /service-role/ path in the caller's partition then attaches to both.
    """
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-behav-mpol-bad-")
    group = ctx.unique_name("sim2real-behav-mpol-bad-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.create_group(GroupName=group)
    ctx.on_cleanup(_teardown(lambda: iam.delete_group(GroupName=group), "NoSuchEntity"))

    partition = role_arn.split(":")[1]
    absent = f"arn:{partition}:iam::aws:policy/{_ABSENT_NAME}"
    wrong_path = f"arn:{partition}:iam::aws:policy/{_REAL_NAME}"
    real = f"arn:{partition}:iam::aws:policy/service-role/{_REAL_NAME}"

    for arn in (absent, wrong_path):
        expected = ("NoSuchEntity", f"Policy {arn} does not exist or is not attachable.")
        got = _error(lambda arn=arn: iam.attach_role_policy(RoleName=role, PolicyArn=arn))
        assert got == expected, f"AttachRolePolicy({arn!r}): expected {expected!r}, got {got!r}"
        got = _error(lambda arn=arn: iam.attach_group_policy(GroupName=group, PolicyArn=arn))
        assert got == expected, f"AttachGroupPolicy({arn!r}): expected {expected!r}, got {got!r}"
    assert _role_attached(iam, role) == set(), "a refused AttachRolePolicy left an attachment"
    assert _group_attached(iam, group) == set(), "a refused AttachGroupPolicy left an attachment"

    iam.attach_role_policy(RoleName=role, PolicyArn=real)
    ctx.on_cleanup(
        _teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=real), "NoSuchEntity")
    )
    iam.attach_group_policy(GroupName=group, PolicyArn=real)
    ctx.on_cleanup(
        _teardown(lambda: iam.detach_group_policy(GroupName=group, PolicyArn=real), "NoSuchEntity")
    )
    assert _role_attached(iam, role) == {real}, f"role {role!r} after attaching {real!r}"
    assert _group_attached(iam, group) == {real}, f"group {group!r} after attaching {real!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
