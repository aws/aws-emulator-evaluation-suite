"""list-lifecycle-executions-rejects-a-workflow-arn."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-lifecycle-executions-rejects-a-workflow-arn"
GROUP = "validation"
SERVICES = ["imagebuilder", "iam"]

_LIFECYCLE_MANAGED_POLICY = "EC2ImageBuilderLifecycleExecutionPolicy"
_TEST_WORKFLOW = """name: sim2real-held-test
description: Launches and terminates a test instance; never run by this check.
schemaVersion: 1.0
steps:
  - name: StartProbeInstance
    action: LaunchInstance
    onFailure: Abort
    inputs:
      waitFor: "ssmAgent"
  - name: StopProbeInstance
    action: TerminateInstance
    onFailure: Continue
    inputs:
      instanceId.$: "$.stepOutputs.StartProbeInstance.instanceId"
"""


def _lifecycle_managed_policy_document(ctx) -> str:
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


def _refusal(fn):
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _lifecycle_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lce-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "imagebuilder.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_LIFECYCLE_MANAGED_POLICY,
                        PolicyDocument=_lifecycle_managed_policy_document(ctx))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName=_LIFECYCLE_MANAGED_POLICY),
            "NoSuchEntity",
        )
    )
    return arn


def _delete_policy_and_wait(ib, arn: str) -> None:
    """Delete the lifecycle policy, then read until it is gone so its role outlives it."""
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
            raise AssertionError("lifecycle policy still readable 60 s after its delete")
        time.sleep(2)


def _create_disabled_policy(ctx, ib, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-lce-pol-")
    request = {
        "name": name,
        "description": "sim2real disabled policy that selects nothing",
        "executionRole": role_arn,
        "resourceType": "AMI_IMAGE",
        "status": "DISABLED",
        "policyDetails": [{"action": {"type": "DELETE"}, "filter": {"type": "COUNT", "value": 3}}],
        "resourceSelection": {"tagMap": {"sim2real-selects-nothing": name}},
        "tags": {"sim2real": CHECK},
    }
    # A new role becomes usable as an execution role only after IAM propagates it.
    delay = 2.0
    for attempt in range(10):
        try:
            arn = ib.create_lifecycle_policy(clientToken=str(uuid.uuid4()), **request)["lifecyclePolicyArn"]
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if attempt == 9 or "executionRole" not in message:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
            continue
        ctx.on_cleanup(lambda a=arn: _delete_policy_and_wait(ib, a))
        return arn
    raise AssertionError("unreachable: the create loop either returns or raises")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLifecycleExecutions refuses a workflow build version ARN as resourceArn, while the
    lifecycle policy ARN beside it lists its run history and the workflow stays unchanged.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/APIReference/API_ListLifecycleExecutions.html
    """
    ib = ctx.client("imagebuilder")
    role_arn = _lifecycle_role(ctx)
    policy_arn = _create_disabled_policy(ctx, ib, role_arn)

    workflow_name = ctx.unique_name("sim2real-lce-wf-")
    workflow_arn = ib.create_workflow(
        name=workflow_name,
        semanticVersion="2.4.1",
        type="TEST",
        data=_TEST_WORKFLOW,
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )["workflowBuildVersionArn"]
    ctx.on_cleanup(
        _teardown(lambda: ib.delete_workflow(workflowBuildVersionArn=workflow_arn), "ResourceNotFoundException")
    )

    control = ib.list_lifecycle_executions(resourceArn=policy_arn)
    assert control["lifecycleExecutions"] == [], (
        f"a disabled policy that selects nothing has run history {control['lifecycleExecutions']!r}"
    )

    got = _refusal(lambda: ib.list_lifecycle_executions(resourceArn=workflow_arn))
    expected = (
        "InvalidParameterValueException",
        "The value supplied for parameter 'resourceArn' is not valid. The provided resource ARN is not valid.",
    )
    assert got == expected, f"a workflow ARN as resourceArn gave {got!r}, expected {expected!r}"

    workflow = ib.get_workflow(workflowBuildVersionArn=workflow_arn)["workflow"]
    assert (workflow["name"], workflow["version"], workflow["type"]) == (workflow_name, "2.4.1", "TEST"), (
        f"the refused listing changed the workflow to {(workflow['name'], workflow['version'], workflow['type'])!r}"
    )
    again = ib.list_lifecycle_executions(resourceArn=policy_arn, maxResults=1)
    assert again["lifecycleExecutions"] == [], (
        f"after the refusal the policy reports run history {again['lifecycleExecutions']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
