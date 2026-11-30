"""cfn-lambda-logging-config-system-log-level-trace-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-logging-config-system-log-level-trace-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"
_STACK_WAIT_S = 360.0


def _body(fn_name: str, system_level: str) -> str:
    """A role plus one zip-file function whose JSON logging uses ``system_level``."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {"Type": "AWS::IAM::Role",
                         "Properties": {"AssumeRolePolicyDocument": trust, "Tags": _LABEL}},
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "LoggingConfig": {"LogFormat": "JSON", "ApplicationLogLevel": "TRACE",
                                      "SystemLogLevel": system_level},
                    "Tags": _LABEL,
                },
            },
        },
    })


def _settled(cfn, stack_id: str) -> dict:
    """The stack once no operation is in progress; raises past the wait budget."""
    give_up = time.monotonic() + _STACK_WAIT_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("IN_PROGRESS"):
            return stack
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {_STACK_WAIT_S}s")
        time.sleep(3)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    try:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("IN_PROGRESS"):
        _settled(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    final = _settled(cfn, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _launch(ctx, cfn, fn_name: str, level: str) -> str:
    stack_name = ctx.unique_name("sim2real-sysloglvl-")
    stack_id = cfn.create_stack(StackName=stack_name, TemplateBody=_body(fn_name, level),
                                Capabilities=["CAPABILITY_IAM"], Tags=_LABEL)["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    return stack_id


def _validation_failures(cfn, stack_id: str) -> list[tuple]:
    rows = []
    for page in cfn.get_paginator("describe_events").paginate(StackName=stack_id):
        for ev in page["OperationEvents"]:
            if ev.get("EventType") == "VALIDATION_ERROR":
                rows.append((ev.get("LogicalResourceId"), ev.get("ValidationName"),
                             ev.get("ValidationStatus"), ev.get("ValidationFailureMode"),
                             ev.get("ValidationPath"), ev.get("ValidationStatusReason") or ""))
    return rows


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Lambda function template whose LoggingConfig SystemLogLevel is TRACE (a level only the
    application filter knows) fails property validation and creates no function; WARN deploys.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-lambda-function-loggingconfig.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    warn_fn = ctx.unique_name("sim2real-syslvl-warn-")
    warn_stack = _launch(ctx, cfn, warn_fn, "WARN")
    status = _settled(cfn, warn_stack)["StackStatus"]
    assert status == "CREATE_COMPLETE", f"the WARN template ended {status!r}, expected CREATE_COMPLETE"
    logging = lam.get_function_configuration(FunctionName=warn_fn)["LoggingConfig"]
    assert (logging["LogFormat"], logging["SystemLogLevel"], logging["ApplicationLogLevel"]) == (
        "JSON", "WARN", "TRACE"), f"Lambda reports LoggingConfig {logging!r} for the WARN function"

    trace_fn = ctx.unique_name("sim2real-syslvl-trace-")
    trace_stack = _launch(ctx, cfn, trace_fn, "TRACE")
    status = _settled(cfn, trace_stack)["StackStatus"]
    assert status == "ROLLBACK_COMPLETE", f"the TRACE template ended {status!r}, expected ROLLBACK_COMPLETE"

    failures = _validation_failures(cfn, trace_stack)
    shapes = [row[:5] for row in failures]
    want = [("Fn", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             "/Resources/Fn/Properties/LoggingConfig/SystemLogLevel")]
    assert shapes == want, f"validation failures {shapes!r}, expected {want!r}"
    assert "TRACE" in failures[0][5], f"the validation reason does not name the value: {failures[0][5]!r}"

    got = _refusal(lambda: lam.get_function(FunctionName=trace_fn))
    partition = warn_stack.split(":")[1]
    arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{trace_fn}"
    assert got == ("ResourceNotFoundException", f"Function not found: {arn}"), (
        f"the refused template must leave no function; GetFunction answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
