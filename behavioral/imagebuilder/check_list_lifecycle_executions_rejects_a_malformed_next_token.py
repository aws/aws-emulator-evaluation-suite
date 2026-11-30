"""list-lifecycle-executions-rejects-a-malformed-next-token."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-lifecycle-executions-rejects-a-malformed-next-token"
GROUP = "lifecycle-executions"
SERVICES = ["imagebuilder", "iam"]

_LIFECYCLE_POLICY = "EC2ImageBuilderLifecycleExecutionPolicy"
_ROLE_NOT_READY = (
    "The value supplied for parameter 'executionRole' is not valid. "
    "The provided role does not exist or does not have sufficient permissions"
)


def _lifecycle_policy_document(ctx) -> str:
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
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_policy(ib, arn: str) -> None:
    """Delete the lifecycle policy, then wait until a read no longer finds it."""
    ib.delete_lifecycle_policy(lifecyclePolicyArn=arn)
    for _ in range(10):
        try:
            ib.get_lifecycle_policy(lifecyclePolicyArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the lifecycle policy was still readable after its delete")


def _create_policy(ib, name: str, role_arn: str) -> str:
    """Create a disabled AMI lifecycle policy, retrying while IAM propagates the new role."""
    def create() -> str:
        return ib.create_lifecycle_policy(
            name=name,
            description="sim2real lifecycle policy that selects nothing",
            status="DISABLED",
            executionRole=role_arn,
            resourceType="AMI_IMAGE",
            policyDetails=[{"action": {"type": "DELETE"}, "filter": {"type": "COUNT", "value": 3}}],
            resourceSelection={"tagMap": {"sim2real-retire": name}},
            clientToken=str(uuid.uuid4()),
            tags={"sim2real": CHECK},
        )["lifecyclePolicyArn"]

    delay = 2.0
    for _ in range(9):
        try:
            return create()
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err["Message"]) != ("InvalidParameterValueException", _ROLE_NOT_READY):
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    return create()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLifecycleExecutions on a lifecycle policy refuses a nextToken it never issued with
    InvalidPaginationTokenException, while the same listing without the token still succeeds.
    """
    ib = ctx.client("imagebuilder")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-iblce-")

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "imagebuilder.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_LIFECYCLE_POLICY,
                        PolicyDocument=_lifecycle_policy_document(ctx))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_LIFECYCLE_POLICY), "NoSuchEntity"))

    policy_arn = _create_policy(ib, name, role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_policy(ib, policy_arn), "ResourceNotFoundException"))

    first = ib.list_lifecycle_executions(resourceArn=policy_arn)
    assert first["lifecycleExecutions"] == [], (
        f"a disabled policy that never ran listed executions: {first['lifecycleExecutions']!r}"
    )
    assert "nextToken" not in first, f"a single empty page carried a nextToken: {first.get('nextToken')!r}"

    paged = ib.list_lifecycle_executions(resourceArn=policy_arn, maxResults=1)
    assert paged["lifecycleExecutions"] == [], (
        f"maxResults=1 listed executions for a policy that never ran: {paged['lifecycleExecutions']!r}"
    )

    got = _refusal(lambda: ib.list_lifecycle_executions(
        resourceArn=policy_arn, nextToken="sim2real-never-issued-token"))
    assert got == (
        "InvalidPaginationTokenException",
        "The Next token is invalid. The provided next token does not meet the required format..",
    ), f"a nextToken the service never issued was answered with {got!r}"

    policy = ib.get_lifecycle_policy(lifecyclePolicyArn=policy_arn)["lifecyclePolicy"]
    assert (policy["name"], policy["status"]) == (name, "DISABLED"), (
        f"the policy read back as {(policy['name'], policy['status'])!r} after the refused listing"
    )

    again = ib.list_lifecycle_executions(resourceArn=policy_arn)
    assert again["lifecycleExecutions"] == [], (
        f"the listing without a token changed after the refusal: {again['lifecycleExecutions']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
