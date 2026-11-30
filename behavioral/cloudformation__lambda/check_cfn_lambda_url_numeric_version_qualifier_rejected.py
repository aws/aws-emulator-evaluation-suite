"""cfn-lambda-url-numeric-version-qualifier-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-url-numeric-version-qualifier-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_CODE = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'qualified'}\n"
_ALIAS = "live"
_WAIT_S = 360.0


def _document(fn_name: str, qualifier: str) -> str:
    """Function, version 1, an alias on it, and an IAM-authenticated URL on ``qualifier``."""
    assume = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role",
                       "Properties": {"AssumeRolePolicyDocument": assume, "Tags": _MARK}},
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["Runner", "Arn"]}, "Code": {"ZipFile": _CODE},
                    "Tags": _MARK,
                },
            },
            "Ver": {"Type": "AWS::Lambda::Version", "Properties": {"FunctionName": {"Ref": "Fn"}}},
            "Live": {
                "Type": "AWS::Lambda::Alias",
                "Properties": {"FunctionName": {"Ref": "Fn"}, "Name": _ALIAS,
                               "FunctionVersion": {"Fn::GetAtt": ["Ver", "Version"]}},
            },
            "Url": {
                "Type": "AWS::Lambda::Url",
                "DependsOn": ["Live"],
                "Properties": {"TargetFunctionArn": {"Fn::GetAtt": ["Fn", "Arn"]},
                               "Qualifier": qualifier, "AuthType": "AWS_IAM"},
            },
        },
    })


def _quiet(cfn, stack_id: str) -> dict:
    """Poll the stack until no operation is in progress, within the wait budget."""
    stop = time.monotonic() + _WAIT_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("IN_PROGRESS"):
            return stack
        if time.monotonic() > stop:
            raise AssertionError(f"stack stuck in {stack['StackStatus']!r} past {_WAIT_S}s")
        time.sleep(3)


def _tear_down(cfn, stack_id: str) -> None:
    """Delete the stack and require DELETE_COMPLETE; a vanished stack is already gone."""
    try:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("IN_PROGRESS"):
        _quiet(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    end = _quiet(cfn, stack_id)["StackStatus"]
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished as {end!r}")


def _deploy(ctx, cfn, fn_name: str, qualifier: str) -> str:
    sid = cfn.create_stack(StackName=ctx.unique_name("sim2real-urlqual-"),
                           TemplateBody=_document(fn_name, qualifier),
                           Capabilities=["CAPABILITY_IAM"], Tags=_MARK)["StackId"]
    ctx.on_cleanup(lambda s=sid: _tear_down(cfn, s))
    return sid


def _property_failures(cfn, stack_id: str) -> list[tuple]:
    found = []
    for page in cfn.get_paginator("describe_events").paginate(StackName=stack_id):
        for ev in page["OperationEvents"]:
            if ev.get("EventType") == "VALIDATION_ERROR":
                found.append((ev.get("LogicalResourceId"), ev.get("ValidationName"),
                              ev.get("ValidationStatus"), ev.get("ValidationFailureMode"),
                              ev.get("ValidationPath")))
    return found


def _denied(call) -> tuple[str, str]:
    """(code, message) ``call`` is refused with; an accepted call raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {out!r}")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::Lambda::Url whose Qualifier is an all-digit version number fails the type's pattern
    and the stack creates no function; the same template qualified by an alias name deploys.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-url.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    alias_fn = ctx.unique_name("sim2real-urlq-alias-")
    alias_stack = _deploy(ctx, cfn, alias_fn, _ALIAS)
    status = _quiet(cfn, alias_stack)["StackStatus"]
    assert status == "CREATE_COMPLETE", f"the alias-qualified template ended {status!r}"
    partition = alias_stack.split(":")[1]
    url_cfg = lam.get_function_url_config(FunctionName=alias_fn, Qualifier=_ALIAS)
    want_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{alias_fn}:{_ALIAS}"
    assert (url_cfg["FunctionArn"], url_cfg["AuthType"]) == (want_arn, "AWS_IAM"), (
        f"the alias URL reads back as {(url_cfg['FunctionArn'], url_cfg['AuthType'])!r}"
    )
    unqualified = _denied(lambda: lam.get_function_url_config(FunctionName=alias_fn))
    assert unqualified == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"only the alias carries a URL, but the unqualified function answered {unqualified!r}"
    )

    digit_fn = ctx.unique_name("sim2real-urlq-digit-")
    digit_stack = _deploy(ctx, cfn, digit_fn, "1")
    status = _quiet(cfn, digit_stack)["StackStatus"]
    assert status == "ROLLBACK_COMPLETE", f"the version-qualified template ended {status!r}"
    rows = _property_failures(cfn, digit_stack)
    want = [("Url", "PROPERTY_VALIDATION", "FAILED", "FAIL", "/Resources/Url/Properties/Qualifier")]
    assert rows == want, f"validation failures {rows!r}, expected {want!r}"

    gone = _denied(lambda: lam.get_function(FunctionName=digit_fn))
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{digit_fn}"
    assert gone == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"a refused template must leave no function; GetFunction answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
