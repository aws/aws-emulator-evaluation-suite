"""list-lifecycle-executions-rejects-an-unissued-next-token."""
from __future__ import annotations

import base64
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-lifecycle-executions-rejects-an-unissued-next-token"
GROUP = "pagination"
SERVICES = ["imagebuilder"]

_EXECUTION_POLICY = "EC2ImageBuilderLifecycleExecutionPolicy"


def _execution_policy_document(ctx) -> str:
    """The statements of the AWS-managed EC2ImageBuilderLifecycleExecutionPolicy policy, as an inline policy."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Ec2ImagePermission",
                "Effect": "Allow",
                "Action": [
                    "ec2:EnableImage",
                    "ec2:DeregisterImage",
                    "ec2:EnableImageDeprecation",
                    "ec2:DescribeImageAttribute",
                    "ec2:DisableImage",
                    "ec2:DisableImageDeprecation"
                ],
                "Resource": "arn:aws:ec2:*::image/*",
                "Condition": {
                    "StringEquals": {
                        "aws:ResourceTag/CreatedBy": "EC2 Image Builder"
                    }
                }
            },
            {
                "Sid": "EC2DeleteSnapshotPermission",
                "Effect": "Allow",
                "Action": "ec2:DeleteSnapshot",
                "Resource": "arn:aws:ec2:*::snapshot/*",
                "Condition": {
                    "StringEquals": {
                        "aws:ResourceTag/CreatedBy": "EC2 Image Builder"
                    }
                }
            },
            {
                "Sid": "EC2TagsPermission",
                "Effect": "Allow",
                "Action": [
                    "ec2:DeleteTags",
                    "ec2:CreateTags"
                ],
                "Resource": [
                    "arn:aws:ec2:*::snapshot/*",
                    "arn:aws:ec2:*::image/*"
                ],
                "Condition": {
                    "StringEquals": {
                        "aws:RequestTag/DeprecatedBy": "EC2 Image Builder",
                        "aws:ResourceTag/CreatedBy": "EC2 Image Builder"
                    },
                    "ForAllValues:StringEquals": {
                        "aws:TagKeys": "DeprecatedBy"
                    }
                }
            },
            {
                "Sid": "ECRImagePermission",
                "Effect": "Allow",
                "Action": [
                    "ecr:BatchGetImage",
                    "ecr:BatchDeleteImage"
                ],
                "Resource": "arn:aws:ecr:*:*:repository/*",
                "Condition": {
                    "StringEquals": {
                        "ecr:ResourceTag/LifecycleExecutionAccess": "EC2 Image Builder"
                    }
                }
            },
            {
                "Sid": "ImageBuilderEC2TagServicePermission",
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeImages",
                    "tag:GetResources",
                    "imagebuilder:DeleteImage"
                ],
                "Resource": "*"
            }
        ]
    }).replace("arn:aws:", f"arn:{partition}:")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; raises itself if it succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _execution_role(ctx, iam, name: str) -> str:
    """A role Image Builder may assume to run lifecycle actions; torn down after its users."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "imagebuilder.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_EXECUTION_POLICY,
                        PolicyDocument=_execution_policy_document(ctx))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_EXECUTION_POLICY), "NoSuchEntity"
    ))
    return arn


def _create_policy(ib, **request) -> str:
    """CreateLifecyclePolicy, retried while the new role is not yet visible to Image Builder."""
    pause = 2.0
    attempt = 1
    while True:
        try:
            return ib.create_lifecycle_policy(clientToken=str(uuid.uuid4()), **request)[
                "lifecyclePolicyArn"
            ]
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if attempt >= 10 or "'executionRole' is not valid" not in message:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
        attempt += 1


def _delete_policy(ib, arn: str) -> None:
    """Delete the policy, then poll until it reads as gone so the role outlives it."""
    try:
        ib.delete_lifecycle_policy(lifecyclePolicyArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 60
    while True:
        try:
            ib.get_lifecycle_policy(lifecyclePolicyArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the lifecycle policy still reads back 60 s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLifecycleExecutions lists a never-run policy as an empty, final page, and refuses a
    nextToken it never issued with InvalidPaginationTokenException, leaving the policy unchanged.
    """
    ib = ctx.client("imagebuilder")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lce-token-")
    role_arn = _execution_role(ctx, iam, name)

    arn = _create_policy(
        ib,
        name=name,
        description="sim2real lifecycle policy that never runs",
        executionRole=role_arn,
        resourceType="AMI_IMAGE",
        policyDetails=[{"action": {"type": "DELETE"}, "filter": {"type": "COUNT", "value": 3}}],
        resourceSelection={"tagMap": {"sim2real-selects": name}},
        status="DISABLED",
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _delete_policy(ib, arn))

    first = ib.list_lifecycle_executions(resourceArn=arn, maxResults=1)
    assert first["lifecycleExecutions"] == [], (
        f"a policy that never ran listed executions: {first['lifecycleExecutions']!r}"
    )
    assert "nextToken" not in first, f"an empty listing still offered nextToken {first.get('nextToken')!r}"

    unissued = base64.b64encode(f"after-{uuid.uuid4().hex}".encode()).decode()
    got = _refusal(lambda: ib.list_lifecycle_executions(resourceArn=arn, nextToken=unissued))
    expected = (
        "InvalidPaginationTokenException",
        "The Next token is invalid. The provided next token does not meet the required format..",
    )
    assert got == expected, f"an unissued nextToken gave {got!r}, expected {expected!r}"

    again = ib.list_lifecycle_executions(resourceArn=arn)
    assert again["lifecycleExecutions"] == [] and "nextToken" not in again, (
        f"the token-less listing changed after the refusal: {again!r}"
    )
    policy = ib.get_lifecycle_policy(lifecyclePolicyArn=arn)["lifecyclePolicy"]
    same = [policy["name"] == name, policy["executionRole"] == role_arn]
    assert policy["status"] == "DISABLED" and all(same), (
        f"the policy read back with status {policy['status']!r}; name and role kept: {same!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
