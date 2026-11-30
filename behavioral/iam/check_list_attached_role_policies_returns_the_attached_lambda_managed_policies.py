"""list-attached-role-policies-returns-the-attached-lambda-managed-policies."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-attached-role-policies-returns-the-attached-lambda-managed-policies"
GROUP = "managed-policies"
SERVICES = ["iam"]

_NAMES = (
    "AWSLambdaBasicExecutionRole",
    "AWSLambdaKinesisExecutionRole",
    "AWSLambdaSQSQueueExecutionRole",
)


def _policy_arn(role_arn: str, name: str) -> str:
    """An AWS managed Lambda execution policy's ARN in the partition of ``role_arn``."""
    return f"arn:{role_arn.split(':')[1]}:iam::aws:policy/service-role/{name}"


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the named already-gone error codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _attached(iam, role: str) -> dict[str, str]:
    """{PolicyArn: PolicyName} across every ListAttachedRolePolicies page of ``role``."""
    out = {}
    for page in iam.get_paginator("list_attached_role_policies").paginate(RoleName=role):
        for p in page["AttachedPolicies"]:
            out[p["PolicyArn"]] = p["PolicyName"]
    return out


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c5",
    "concern:representation",
    "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
    "depends:aws-managed-policy:AWSLambdaKinesisExecutionRole",
    "depends:aws-managed-policy:AWSLambdaSQSQueueExecutionRole",
    "plane:control",
)
def run(ctx) -> None:
    """ListAttachedRolePolicies on a Lambda role returns exactly the AWS managed execution policies
    attached to it, each under its partition ARN and name, and drops one once it is detached.
    """
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-behav-mpol-list-")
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

    assert _attached(iam, role) == {}, f"a new role {role!r} lists attached policies"

    arns = {name: _policy_arn(role_arn, name) for name in _NAMES}
    for name, arn in arns.items():
        iam.attach_role_policy(RoleName=role, PolicyArn=arn)
        ctx.on_cleanup(
            _teardown(
                lambda arn=arn: iam.detach_role_policy(RoleName=role, PolicyArn=arn),
                "NoSuchEntity",
            )
        )

    listed = _attached(iam, role)
    expected = {arn: name for name, arn in arns.items()}
    assert listed == expected, (
        f"ListAttachedRolePolicies({role!r}) after attaching {sorted(expected)}: {listed!r}"
    )

    dropped = arns["AWSLambdaSQSQueueExecutionRole"]
    iam.detach_role_policy(RoleName=role, PolicyArn=dropped)
    listed = _attached(iam, role)
    expected.pop(dropped)
    assert listed == expected, (
        f"ListAttachedRolePolicies({role!r}) after detaching {dropped!r}: {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
