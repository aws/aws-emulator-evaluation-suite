"""cfn-lambda-system-tags-land-on-function-not-on-its-permission."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-system-tags-land-on-function-not-on-its-permission"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_STACK_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_CODE_TEXT = "def handler(event, context):\n    return {'seen': sorted(event)}\n"
_SYSTEM = "aws:cloudformation:"
_IDLE_BUDGET_S = 360.0


def _tagged_template(fn_name: str) -> str:
    """A function with no Tags of its own and one S3 invoke grant on it, scoped to this account."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "WorkerRole": {"Type": "AWS::IAM::Role",
                           "Properties": {"AssumeRolePolicyDocument": trust}},
            "Worker": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["WorkerRole", "Arn"]}, "Code": {"ZipFile": _CODE_TEXT},
                },
            },
            "S3Invoke": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {"FunctionName": {"Ref": "Worker"}, "Action": "lambda:InvokeFunction",
                               "Principal": "s3.amazonaws.com",
                               "SourceAccount": {"Ref": "AWS::AccountId"}},
            },
        },
    })


def _idle(cfn, stack_id: str) -> dict:
    """The stack when its operation has finished; raises after the idle budget."""
    finish_by = time.monotonic() + _IDLE_BUDGET_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("IN_PROGRESS"):
            return stack
        if time.monotonic() > finish_by:
            raise AssertionError(f"stack not settled ({stack['StackStatus']!r}) after {_IDLE_BUDGET_S}s")
        time.sleep(3)


def _unstack(cfn, stack_id: str) -> None:
    """Delete the stack; only DELETE_COMPLETE counts as done."""
    try:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("IN_PROGRESS"):
        _idle(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    result = _idle(cfn, stack_id)["StackStatus"]
    if result != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete settled as {result!r}")


def _physical(cfn, stack_id: str, logical: str) -> str:
    detail = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)
    return detail["StackResourceDetail"]["PhysicalResourceId"]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack stamps its aws:cloudformation system tags and stack tags on the Lambda function only;
    the permission statement it adds carries none, and the function keeps its own logical id.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-resource-tags.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    fn_name = ctx.unique_name("sim2real-systag-fn-")
    stack_name = ctx.unique_name("sim2real-systag-")
    stack_id = cfn.create_stack(StackName=stack_name, TemplateBody=_tagged_template(fn_name),
                                Capabilities=["CAPABILITY_IAM"], Tags=_STACK_TAGS)["StackId"]
    ctx.on_cleanup(lambda s=stack_id: _unstack(cfn, s))
    status = _idle(cfn, stack_id)["StackStatus"]
    assert status == "CREATE_COMPLETE", f"the stack ended {status!r}, expected CREATE_COMPLETE"

    fn_arn = lam.get_function_configuration(FunctionName=fn_name)["FunctionArn"]
    fn_tags = lam.list_tags(Resource=fn_arn)["Tags"]
    want_tags = {
        f"{_SYSTEM}stack-name": stack_name,
        f"{_SYSTEM}stack-id": stack_id,
        f"{_SYSTEM}logical-id": "Worker",
        "sim2real": CHECK,
    }
    assert fn_tags == want_tags, f"the function's tags are {sorted(fn_tags)!r}, expected {sorted(want_tags)!r}"

    sid = _physical(cfn, stack_id, "S3Invoke")
    statements = json.loads(lam.get_policy(FunctionName=fn_name)["Policy"])["Statement"]
    assert [s["Sid"] for s in statements] == [sid], (
        f"the policy holds {len(statements)} statement(s), expected exactly the stack's one grant"
    )
    grant = statements[0]
    assert grant["Condition"] == {"StringEquals": {"AWS:SourceAccount": ctx.account}}, (
        f"the grant's Condition is {grant['Condition']!r}, expected only the SourceAccount match"
    )
    assert sorted(grant) == ["Action", "Condition", "Effect", "Principal", "Resource", "Sid"], (
        f"the grant statement has members {sorted(grant)!r}"
    )
    assert _SYSTEM not in json.dumps(grant), f"system tag keys leaked into the grant: {grant!r}"
    assert (grant["Effect"], grant["Action"], grant["Principal"], grant["Resource"]) == (
        "Allow", "lambda:InvokeFunction", {"Service": "s3.amazonaws.com"}, fn_arn), (
        f"the grant reads back as {grant!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
