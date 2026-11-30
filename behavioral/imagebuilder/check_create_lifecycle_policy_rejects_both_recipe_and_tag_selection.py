"""create-lifecycle-policy-rejects-both-recipe-and-tag-selection."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-lifecycle-policy-rejects-both-recipe-and-tag-selection"
GROUP = "lifecycle-policies"
SERVICES = ["imagebuilder"]

_MANAGED = "EC2ImageBuilderLifecycleExecutionPolicy"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "imagebuilder.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
# Deprecate only, past ten years of age, so a policy that ever matched anything would act mildly.
_DETAILS = [{"action": {"type": "DEPRECATE"}, "filter": {"type": "AGE", "value": 10, "unit": "YEARS"}}]


def _managed_document(ctx) -> str:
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


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {result!r}")


def _drop_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=_MANAGED)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _drop_policy(ib, arn: str) -> None:
    """Delete the lifecycle policy and wait until a read no longer finds it."""
    try:
        ib.delete_lifecycle_policy(lifecyclePolicyArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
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
            raise AssertionError("the deleted lifecycle policy was still readable after 60s")
        time.sleep(2)


def _named(ib, name: str) -> list:
    """ARNs of lifecycle policies the name filter returns, over every page."""
    arns = []
    token = None
    while True:
        kwargs = {"filters": [{"name": "name", "values": [name]}]}
        if token:
            kwargs["nextToken"] = token
        page = ib.list_lifecycle_policies(**kwargs)
        arns.extend(p["arn"] for p in page.get("lifecyclePolicySummaryList", []))
        token = page.get("nextToken")
        if not token:
            return arns


def _create_once_role_is_usable(ib, **kwargs) -> str:
    """Create, retrying while the new execution role is not yet usable (IAM propagation)."""
    for attempt in range(8):
        try:
            return ib.create_lifecycle_policy(clientToken=str(uuid.uuid4()), **kwargs)["lifecyclePolicyArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle policy must select images by recipes or by tags, not both: naming both is refused
    and creates nothing, while the tag selection alone is accepted and has no execution history yet.
    """
    ib = ctx.client("imagebuilder")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-behav-lcrole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName=_MANAGED,
                        PolicyDocument=_managed_document(ctx))

    by_tag = {"tagMap": {"sim2real-select": ctx.unique_name("sel-")}}
    common = {"executionRole": role_arn, "resourceType": "AMI_IMAGE", "policyDetails": _DETAILS,
              "tags": {"sim2real": CHECK}}

    control_name = ctx.unique_name("sim2real-behav-lcok-")
    control = _create_once_role_is_usable(ib, name=control_name, resourceSelection=by_tag, **common)
    ctx.on_cleanup(lambda a=control: _drop_policy(ib, a))

    refused_name = ctx.unique_name("sim2real-behav-lcboth-")
    refused_arn = f"arn:aws:imagebuilder:{ctx.region}:{ctx.account}:lifecycle-policy/{refused_name.lower()}"
    # Registered before the call so an over-permissive target cannot leak the policy.
    ctx.on_cleanup(lambda: _drop_policy(ib, refused_arn))
    both = dict(by_tag, recipes=[{"name": control_name, "semanticVersion": "1.0.0"}])
    got = _refusal(
        lambda: ib.create_lifecycle_policy(
            clientToken=str(uuid.uuid4()), name=refused_name, resourceSelection=both, **common
        )
    )
    assert got == (
        "InvalidParameterCombinationException",
        "The value supplied for parameter 'resourceSelection.tagMap' and 'resourceSelection.recipes' "
        "is not valid. You must provide exactly one resource selection criteria.",
    ), f"a selection naming both recipes and tags was answered {got!r}"

    assert _named(ib, refused_name) == [], f"the refused policy is listed: {_named(ib, refused_name)!r}"
    listed = _named(ib, control_name)
    assert listed == [control], f"the name filter for the accepted policy returned {len(listed)} policies"

    policy = ib.get_lifecycle_policy(lifecyclePolicyArn=control)["lifecyclePolicy"]
    assert policy["resourceSelection"] == by_tag, (
        f"the accepted policy stores selection {policy['resourceSelection']!r}"
    )
    history = ib.list_lifecycle_executions(resourceArn=control)["lifecycleExecutions"]
    assert history == [], f"a policy that never ran reports {len(history)} executions"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
