"""deploy-lambda-resource-policy-leaves-the-function-system-tags-to-the-function."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-resource-policy-leaves-the-function-system-tags-to-the-function"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_HANDLER = "def handler(event, context):\n    return {'served_by': context.function_name}\n"
_SYSTEM_PREFIX = "aws:cloudformation:"


def _stack_body(fn_name: str, account: str) -> str:
    """Role, function and a resource policy that grants S3 in this account the invoke action."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "S3InvokeFromOwnAccount",
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "lambda:InvokeFunction",
            "Resource": {"Fn::GetAtt": ["Worker", "Arn"]},
            "Condition": {"StringEquals": {"AWS:SourceAccount": account}},
        }],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "WorkerRole": {"Type": "AWS::IAM::Role",
                           "Properties": {"AssumeRolePolicyDocument": trust}},
            "Worker": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["WorkerRole", "Arn"]}, "Code": {"ZipFile": _HANDLER}}},
            "WorkerPolicy": {"Type": "AWS::Lambda::ResourcePolicy", "Properties": {
                "ResourceArn": {"Fn::GetAtt": ["Worker", "Arn"]}, "PolicyDocument": grant}},
        },
    })


def _status(cfn, stack_id: str) -> str:
    """The stack's status; a stack id CloudFormation no longer knows reads as GONE."""
    try:
        return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in str(exc):
            return "GONE"
        raise


def _settle(cfn, stack_id: str, deadline_s: float) -> str:
    """Poll until the stack leaves every *_IN_PROGRESS state; raise if it never does."""
    end = time.monotonic() + deadline_s
    while True:
        status = _status(cfn, stack_id)
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {deadline_s}s")
        time.sleep(5)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait; raise unless it is gone."""
    if _settle(cfn, stack_id, 600) in ("GONE", "DELETE_COMPLETE"):
        return
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id, 600)
    if final not in ("GONE", "DELETE_COMPLETE"):
        raise AssertionError(f"stack delete ended {final!r}")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"call was expected to fail but returned {got!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's AWS::Lambda::ResourcePolicy installs its statement on the function but takes no
    CloudFormation system tags: the function keeps its own logical-id tag and the stack's tags."""
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-xsvc-rpol-fn-")
    stack = ctx.unique_name("sim2real-xsvc-rpol-")
    label = ctx.unique_name("label-")

    stack_id = cfn.create_stack(
        StackName=stack,
        TemplateBody=_stack_body(fn_name, ctx.account),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "deployment-label", "Value": label}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    status = _settle(cfn, stack_id, 600)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}, expected CREATE_COMPLETE"

    fn_arn = lam.get_function(FunctionName=fn_name)["Configuration"]["FunctionArn"]
    policy_res = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="WorkerPolicy")["StackResourceDetail"]
    assert policy_res["ResourceStatus"] == "CREATE_COMPLETE", (
        f"WorkerPolicy status {policy_res['ResourceStatus']!r}, expected CREATE_COMPLETE")
    assert policy_res["PhysicalResourceId"] == fn_arn, (
        "the resource policy's physical id is not the ARN of the function it governs: "
        f"{policy_res['PhysicalResourceId']!r}")

    statements = json.loads(lam.get_policy(FunctionName=fn_name)["Policy"])["Statement"]
    sids = sorted(s.get("Sid") for s in statements)
    assert sids == ["S3InvokeFromOwnAccount"], f"function policy statement ids {sids!r}"
    cond = statements[0].get("Condition")
    assert cond == {"StringEquals": {"AWS:SourceAccount": ctx.account}}, (
        f"statement condition {cond!r} does not carry the template's source-account condition")

    fn_tags = lam.list_tags(Resource=fn_arn)["Tags"]
    system = {k: v for k, v in fn_tags.items() if k.startswith(_SYSTEM_PREFIX)}
    assert set(system) == {_SYSTEM_PREFIX + "logical-id", _SYSTEM_PREFIX + "stack-id",
                           _SYSTEM_PREFIX + "stack-name"}, f"system tag keys {sorted(system)!r}"
    assert system[_SYSTEM_PREFIX + "logical-id"] == "Worker", (
        f"function logical-id tag {system[_SYSTEM_PREFIX + 'logical-id']!r}, expected 'Worker': "
        "the resource policy's system tags must not land on the function it targets")
    assert system[_SYSTEM_PREFIX + "stack-id"] == stack_id, "stack-id tag does not name the stack"
    assert system[_SYSTEM_PREFIX + "stack-name"] == stack, (
        f"stack-name tag {system[_SYSTEM_PREFIX + 'stack-name']!r}, expected the stack's name")
    assert fn_tags.get("deployment-label") == label, (
        f"stack tag deployment-label on the function was {fn_tags.get('deployment-label')!r}")

    _drop_stack(cfn, stack_id)
    got = _refusal(lambda: lam.get_function(FunctionName=fn_name))
    assert got == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"reading the function after the stack delete gave {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
