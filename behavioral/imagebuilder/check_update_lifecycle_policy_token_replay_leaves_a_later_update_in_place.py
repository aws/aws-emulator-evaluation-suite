"""update-lifecycle-policy-token-replay-leaves-a-later-update-in-place."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-lifecycle-policy-token-replay-leaves-a-later-update-in-place"
GROUP = "idempotency"
SERVICES = ["imagebuilder"]

# Codes Image Builder answers while a just-created IAM role or instance profile propagates.
_NOT_YET_VISIBLE = ("InvalidParameterValueException", "InvalidRequestException")


def _gone(undo, *missing_codes):
    """Cleanup that treats only the resource's own not-found codes as already deleted."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return _run


def _execution_role(ctx) -> str:
    """A role Image Builder may assume to act on AMIs it created, and nothing else."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-iblcp-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "imagebuilder.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    built_by_image_builder = {"StringEquals": {"aws:ResourceTag/CreatedBy": "EC2 Image Builder"}}
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["ec2:DeregisterImage", "ec2:EnableImageDeprecation", "ec2:DisableImageDeprecation",
                           "ec2:DescribeImageAttribute", "ec2:DisableImage", "ec2:EnableImage"],
                "Resource": "arn:aws:ec2:*::image/*",
                "Condition": built_by_image_builder,
            },
            {
                "Effect": "Allow",
                "Action": "ec2:DeleteSnapshot",
                "Resource": "arn:aws:ec2:*::snapshot/*",
                "Condition": built_by_image_builder,
            },
            {
                "Effect": "Allow",
                "Action": ["ec2:DescribeImages", "tag:GetResources", "imagebuilder:DeleteImage"],
                "Resource": "*",
            },
        ],
    }
    made = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="lifecycle-actions", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="lifecycle-actions"), "NoSuchEntity")
    )
    return made["Role"]["Arn"]


def _rule(count: int) -> list:
    return [{"action": {"type": "DELETE"}, "filter": {"type": "COUNT", "value": count}}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An UpdateLifecyclePolicy replayed with an earlier clientToken and identical parameters
    succeeds but does not re-apply its settings over a later update.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/APIReference/API_UpdateLifecyclePolicy.html
    """
    ib = ctx.client("imagebuilder")
    role_arn = _execution_role(ctx)
    name = ctx.unique_name("sim2real-iblcp-")
    selection = {"tagMap": {ctx.unique_name("sim2real-iblcp-sel-"): "selected"}}

    # A new role becomes assumable by Image Builder only after IAM propagates it.
    arn = None
    for attempt in range(10):
        try:
            arn = ib.create_lifecycle_policy(
                name=name,
                description="created",
                status="DISABLED",
                executionRole=role_arn,
                resourceType="AMI_IMAGE",
                policyDetails=_rule(5),
                resourceSelection=selection,
                clientToken=str(uuid.uuid4()),
                tags={"sim2real": CHECK},
            )["lifecyclePolicyArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET_VISIBLE or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _gone(lambda: ib.delete_lifecycle_policy(lifecyclePolicyArn=arn), "ResourceNotFoundException")
    )
    assert re.fullmatch(
        rf"arn:aws[^:]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}:lifecycle-policy/{re.escape(name.lower())}",
        arn,
    ), f"lifecycle policy ARN has an unexpected form: {arn!r}"

    def stored():
        p = ib.get_lifecycle_policy(lifecyclePolicyArn=arn)["lifecyclePolicy"]
        return p.get("description"), p["policyDetails"][0]["filter"]["value"], p["status"]

    first = dict(
        lifecyclePolicyArn=arn,
        description="first update",
        status="DISABLED",
        executionRole=role_arn,
        resourceType="AMI_IMAGE",
        policyDetails=_rule(7),
        resourceSelection=selection,
        clientToken=str(uuid.uuid4()),
    )
    answer = ib.update_lifecycle_policy(**first)
    assert answer["lifecyclePolicyArn"] == arn, (
        f"the first update named {answer.get('lifecyclePolicyArn')!r}, not the policy updated"
    )
    got = stored()
    assert got == ("first update", 7, "DISABLED"), f"after the first update the stored policy is {got!r}"

    ib.update_lifecycle_policy(
        lifecyclePolicyArn=arn,
        description="second update",
        status="DISABLED",
        executionRole=role_arn,
        resourceType="AMI_IMAGE",
        policyDetails=_rule(9),
        resourceSelection=selection,
        clientToken=str(uuid.uuid4()),
    )
    got = stored()
    assert got == ("second update", 9, "DISABLED"), f"after the second update the stored policy is {got!r}"

    replay = ib.update_lifecycle_policy(**first)
    assert replay["lifecyclePolicyArn"] == arn, (
        f"the replay named {replay.get('lifecyclePolicyArn')!r}, not the policy updated"
    )

    got = stored()
    assert got == ("second update", 9, "DISABLED"), (
        f"replaying the first update's token changed the stored policy to {got!r}; "
        "the later update should still be in place"
    )

    listed = [
        item["arn"]
        for page in ib.get_paginator("list_lifecycle_policies").paginate(
            filters=[{"name": "name", "values": [name]}]
        )
        for item in page["lifecyclePolicySummaryList"]
    ]
    assert listed == [arn], f"a name-filtered listing returned {listed!r}, expected only the policy updated"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
