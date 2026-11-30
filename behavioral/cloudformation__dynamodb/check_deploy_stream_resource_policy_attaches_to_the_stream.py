"""deploy-stream-resource-policy-attaches-to-the-stream."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-stream-resource-policy-attaches-to-the-stream"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb"]


def _wait(cf, stack_id: str, budget_s: float = 600.0) -> dict:
    """The stack once it leaves every *_IN_PROGRESS state."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(4)


def _delete_stack(cf, stack_id: str):
    """A cleanup that deletes the stack and raises unless it reaches DELETE_COMPLETE."""

    def run_delete() -> None:
        cf.delete_stack(StackName=stack_id)
        status = _wait(cf, stack_id)["StackStatus"]
        if status != "DELETE_COMPLETE":
            raise AssertionError(f"stack delete ended {status!r}")

    return run_delete


def _failure_reasons(cf, stack_id: str) -> list:
    reasons = []
    for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        reasons += [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                    for e in page["StackEvents"] if e["ResourceStatus"].endswith("_FAILED")]
    return reasons


def _template(name: str, account: str) -> str:
    """A table with a NEW_IMAGE stream whose StreamSpecification carries a resource policy."""
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": ["dynamodb:DescribeStream", "dynamodb:GetRecords"], "Resource": "*"}]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Table": {"Type": "AWS::DynamoDB::Table", "Properties": {
            "TableName": name,
            "BillingMode": "PAY_PER_REQUEST",
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
            "StreamSpecification": {"StreamViewType": "NEW_IMAGE",
                                    "ResourcePolicy": {"PolicyDocument": policy}},
            "Tags": [{"Key": "sim2real", "Value": name}],
        }}},
        "Outputs": {"Stream": {"Value": {"Fn::GetAtt": ["Table", "StreamArn"]}}},
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """StreamSpecification.ResourcePolicy deploys and is attached to the table's stream ARN, where
    GetResourcePolicy returns a policy granting the declared stream actions.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-dynamodb-table-streamspecification.html
    """
    cf = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-deploy-strp-")
    stack_id = cf.create_stack(StackName=name, TemplateBody=_template(name, ctx.account))["StackId"]
    ctx.on_cleanup(_delete_stack(cf, stack_id))
    stack = _wait(cf, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {stack['StackStatus']!r}: {_failure_reasons(cf, stack_id)!r}"
    )
    stream_arn = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}["Stream"]
    assert stream_arn == ddb.describe_table(TableName=name)["Table"]["LatestStreamArn"], (
        f"the StreamArn output {stream_arn!r} is not the table's LatestStreamArn"
    )
    doc = json.loads(ddb.get_resource_policy(ResourceArn=stream_arn)["Policy"])
    actions = sorted(a for s in doc["Statement"] for a in (
        s["Action"] if isinstance(s["Action"], list) else [s["Action"]]))
    assert actions == ["dynamodb:DescribeStream", "dynamodb:GetRecords"], (
        f"the stream's resource policy grants {actions!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
