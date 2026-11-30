"""list-lifecycle-executions-rejects-a-component-arn."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-lifecycle-executions-rejects-a-component-arn"
GROUP = "validation"
SERVICES = ["imagebuilder"]

_LIFECYCLE_ACCESS = "EC2ImageBuilderLifecycleExecutionPolicy"
_DOCUMENT = """name: sim2real-echo
schemaVersion: 1.0
phases:
  - name: build
    steps:
      - name: Say
        action: ExecuteBash
        inputs:
          commands:
            - echo lifecycle
"""


def _lifecycle_access_document(ctx) -> str:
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


def _lifecycle_role(ctx, iam, name: str) -> str:
    """A role the Image Builder service may assume for lifecycle runs."""
    doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "imagebuilder.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(doc), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_LIFECYCLE_ACCESS,
                        PolicyDocument=_lifecycle_access_document(ctx))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_LIFECYCLE_ACCESS), "NoSuchEntity"
    ))
    return arn


def _policy(ib, name: str, role_arn: str) -> str:
    """A DISABLED policy; CreateLifecyclePolicy is retried only while the role is not yet usable."""
    delay = 2.0
    attempt = 1
    while True:
        try:
            return ib.create_lifecycle_policy(
                name=name,
                executionRole=role_arn,
                resourceType="AMI_IMAGE",
                policyDetails=[{"action": {"type": "DISABLE"}, "filter": {"type": "AGE", "value": 2, "unit": "YEARS"}}],
                resourceSelection={"tagMap": {"sim2real-scope": name}},
                status="DISABLED",
                clientToken=str(uuid.uuid4()),
                tags={"sim2real": CHECK},
            )["lifecyclePolicyArn"]
        except ClientError as exc:
            if attempt >= 10 or "'executionRole' is not valid" not in exc.response["Error"].get("Message", ""):
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
        attempt += 1


def _drop_policy(ib, arn: str) -> None:
    """Delete the policy and poll GetLifecyclePolicy until it is gone, before its role goes."""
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
            raise AssertionError("the lifecycle policy was still readable 60 s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLifecycleExecutions takes a lifecycle policy or image ARN only: the check's own policy
    lists, while the ARN of a component it owns is refused as an invalid parameter.
    """
    ib = ctx.client("imagebuilder")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lce-arn-")
    role_arn = _lifecycle_role(ctx, iam, name)

    component_arn = ib.create_component(
        name=name,
        semanticVersion="1.0.0",
        platform="Linux",
        data=_DOCUMENT,
        description="sim2real component whose ARN is not a lifecycle resource",
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )["componentBuildVersionArn"]
    ctx.on_cleanup(_teardown(
        lambda: ib.delete_component(componentBuildVersionArn=component_arn), "ResourceNotFoundException"
    ))

    policy_arn = _policy(ib, name, role_arn)
    ctx.on_cleanup(lambda: _drop_policy(ib, policy_arn))

    listed = ib.list_lifecycle_executions(resourceArn=policy_arn)
    assert listed["lifecycleExecutions"] == [], (
        f"the never-run policy listed {len(listed['lifecycleExecutions'])} execution(s)"
    )

    got = _refusal(lambda: ib.list_lifecycle_executions(resourceArn=component_arn))
    expected = (
        "InvalidParameterValueException",
        "The value supplied for parameter 'resourceArn' is not valid. The provided resource ARN is not valid.",
    )
    assert got == expected, f"a component ARN gave code {got[0]!r}; message matched: {got == expected!r}"

    component = ib.get_component(componentBuildVersionArn=component_arn)["component"]
    assert component["name"] == name and component["version"] == "1.0.0", (
        f"the component read back as version {component['version']!r}, name kept: {component['name'] == name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
