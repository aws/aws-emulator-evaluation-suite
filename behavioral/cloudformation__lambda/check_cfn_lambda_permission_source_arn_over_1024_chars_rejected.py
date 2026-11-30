"""cfn-lambda-permission-source-arn-over-1024-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-permission-source-arn-over-1024-chars-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAGSET = [{"Key": "sim2real", "Value": CHECK}]
_HANDLER_SRC = "def handler(event, context):\n    return len(event.get('Records', []))\n"
_MAX_LEN = 1024
_PATIENCE_S = 360.0


def _source_arn(partition: str, length: int) -> str:
    """An S3 bucket ARN padded with 'b' to exactly ``length`` characters."""
    head = f"arn:{partition}:s3:::sim2real-src-"
    return head + "b" * (length - len(head))


def _stack_text(fn_name: str, source_arn: str) -> str:
    """Role, zip-file function and an S3 invoke grant scoped to this account and ``source_arn``."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "FnRole": {"Type": "AWS::IAM::Role",
                       "Properties": {"AssumeRolePolicyDocument": trust, "Tags": _TAGSET}},
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["FnRole", "Arn"]}, "Code": {"ZipFile": _HANDLER_SRC},
                    "Tags": _TAGSET,
                },
            },
            "Grant": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {"FunctionName": {"Ref": "Fn"}, "Action": "lambda:InvokeFunction",
                               "Principal": "s3.amazonaws.com",
                               "SourceAccount": {"Ref": "AWS::AccountId"},
                               "SourceArn": source_arn},
            },
        },
    })


def _until_idle(cfn, stack_id: str) -> dict:
    """The stack after its current operation ends; raises if it outlasts the patience budget."""
    limit = time.monotonic() + _PATIENCE_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("IN_PROGRESS"):
            return stack
        if time.monotonic() > limit:
            raise AssertionError(f"stack remained {stack['StackStatus']!r} beyond {_PATIENCE_S}s")
        time.sleep(3)


def _discard(cfn, stack_id: str) -> None:
    """Delete the stack; anything but DELETE_COMPLETE raises."""
    try:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("IN_PROGRESS"):
        _until_idle(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    outcome = _until_idle(cfn, stack_id)["StackStatus"]
    if outcome != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete reached {outcome!r}")


def _stand_up(ctx, cfn, fn_name: str, source_arn: str) -> str:
    sid = cfn.create_stack(StackName=ctx.unique_name("sim2real-srcarn-"),
                           TemplateBody=_stack_text(fn_name, source_arn),
                           Capabilities=["CAPABILITY_IAM"], Tags=_TAGSET)["StackId"]
    ctx.on_cleanup(lambda s=sid: _discard(cfn, s))
    return sid


def _invalid_properties(cfn, stack_id: str) -> list[tuple]:
    out = []
    for page in cfn.get_paginator("describe_events").paginate(StackName=stack_id):
        for ev in page["OperationEvents"]:
            if ev.get("EventType") == "VALIDATION_ERROR":
                out.append((ev.get("LogicalResourceId"), ev.get("ValidationName"),
                            ev.get("ValidationStatus"), ev.get("ValidationFailureMode"),
                            ev.get("ValidationPath")))
    return out


def _rejection(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; if it succeeds, AssertionError."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to fail, it returned {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::Lambda::Permission SourceArn of 1025 characters fails property validation and the
    stack creates no function; at exactly 1024 the grant lands in the function policy verbatim.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-permission.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    at_limit = _source_arn(partition, _MAX_LEN)
    assert len(at_limit) == _MAX_LEN, f"built a {len(at_limit)}-character SourceArn"
    fit_fn = ctx.unique_name("sim2real-srcarn-fit-")
    fit_stack = _stand_up(ctx, cfn, fit_fn, at_limit)
    status = _until_idle(cfn, fit_stack)["StackStatus"]
    assert status == "CREATE_COMPLETE", f"the 1024-character template ended {status!r}"
    statements = json.loads(lam.get_policy(FunctionName=fit_fn)["Policy"])["Statement"]
    conditions = [s.get("Condition") for s in statements]
    want_cond = {"StringEquals": {"AWS:SourceAccount": ctx.account},
                 "ArnLike": {"AWS:SourceArn": at_limit}}
    assert conditions == [want_cond], (
        f"policy conditions {conditions!r} do not carry the 1024-character SourceArn and account"
    )

    over = _source_arn(partition, _MAX_LEN + 1)
    long_fn = ctx.unique_name("sim2real-srcarn-long-")
    long_stack = _stand_up(ctx, cfn, long_fn, over)
    status = _until_idle(cfn, long_stack)["StackStatus"]
    assert status == "ROLLBACK_COMPLETE", f"the 1025-character template ended {status!r}"
    rows = _invalid_properties(cfn, long_stack)
    want = [("Grant", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             "/Resources/Grant/Properties/SourceArn")]
    assert rows == want, f"validation failures {rows!r}, expected {want!r}"

    absent = _rejection(lambda: lam.get_function(FunctionName=long_fn))
    arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{long_fn}"
    assert absent == ("ResourceNotFoundException", f"Function not found: {arn}"), (
        f"a refused template must leave no function; GetFunction answered {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
