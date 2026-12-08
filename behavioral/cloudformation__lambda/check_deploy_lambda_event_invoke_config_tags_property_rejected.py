"""deploy-lambda-event-invoke-config-tags-property-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-event-invoke-config-tags-property-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_STAMP = [{"Key": "sim2real", "Value": CHECK}]
_SRC = "def handler(event, context):\n    return event\n"


def _body(fn_name: str, tagged: bool) -> str:
    """A function and its $LATEST async-invoke settings; ``tagged`` adds Tags to the settings."""
    settings = {"FunctionName": {"Ref": "Target"}, "Qualifier": "$LATEST",
                "MaximumRetryAttempts": 1, "MaximumEventAgeInSeconds": 900}
    if tagged:
        settings["Tags"] = _STAMP
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Identity": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Tags": _STAMP}},
            "Target": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["Identity", "Arn"]}, "Code": {"ZipFile": _SRC},
                "Timeout": 5, "Tags": _STAMP}},
            "AsyncSettings": {"Type": "AWS::Lambda::EventInvokeConfig", "Properties": settings},
        },
    })


def _idle(cfn, stack_id: str, cap_s: float = 420.0) -> str:
    """Stack status once nothing is in progress; an unexecuted plan rests at REVIEW_IN_PROGRESS."""
    stop = time.monotonic() + cap_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "REVIEW_IN_PROGRESS" or not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r} after {cap_s:.0f}s")
        time.sleep(2)


def _dispose(cfn, stack_id: str) -> None:
    """Delete the stack and wait until CloudFormation reports it gone."""
    cfn.delete_stack(StackName=stack_id)
    stop = time.monotonic() + 420.0
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if not status.endswith("_IN_PROGRESS"):
            raise AssertionError(f"stack delete ended {status!r}")
        if time.monotonic() > stop:
            raise AssertionError(f"stack delete still {status!r} after 420s")
        time.sleep(2)


def _planned(cfn, change_set_id: str) -> dict:
    stop = time.monotonic() + 180.0
    while True:
        cs = cfn.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cs
        if time.monotonic() > stop:
            raise AssertionError(f"change set at {cs['Status']!r} after 180s")
        time.sleep(2)


def _plan_errors(cfn, change_set_id: str) -> list:
    """(resource, check, mode, path) of every failed validation the plan recorded."""
    events = [ev for page in cfn.get_paginator("describe_events").paginate(
        ChangeSetName=change_set_id) for ev in page["OperationEvents"]]
    return sorted((ev.get("LogicalResourceId"), ev.get("ValidationName"),
                   ev.get("ValidationFailureMode"), ev.get("ValidationPath"))
                  for ev in events
                  if ev.get("EventType") == "VALIDATION_ERROR"
                  and ev.get("ValidationStatus") == "FAILED")


def _sweep_logs(logs, group: str, cap_s: float = 120.0) -> None:
    """Delete ``group`` until three consecutive reads miss it; raises past ``cap_s``."""
    stop = time.monotonic() + cap_s
    gone = 0
    while gone < 3:
        found = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
                 if g["logGroupName"] == group]
        if found:
            gone = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            gone += 1
        if gone < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {group} still back after {cap_s:.0f}s")
            time.sleep(2)


def _refusal_of(fn) -> tuple:
    """(code, message) ``fn`` is refused with; an answer instead fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a refusal was expected, the call answered {answer!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """AWS::Lambda::EventInvokeConfig supports no tags: a plan giving it Tags fails validation at
    that property and configures nothing, while the untagged twin applies its retry settings.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-eventinvokeconfig.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    # Control: the untagged settings reach the function's async-invoke configuration.
    plain = ctx.unique_name("sim2real-xsvc-eictag-ok-")
    ctx.on_cleanup(lambda: _sweep_logs(logs, f"/aws/lambda/{plain}"))
    plain_id = cfn.create_stack(StackName=plain, TemplateBody=_body(plain, False),
                                Capabilities=["CAPABILITY_IAM"], Tags=_STAMP)["StackId"]
    ctx.on_cleanup(lambda sid=plain_id: _dispose(cfn, sid))
    status = _idle(cfn, plain_id)
    assert status == "CREATE_COMPLETE", f"the untagged stack ended {status!r}"
    conf = lam.get_function_event_invoke_config(FunctionName=plain, Qualifier="$LATEST")
    assert (conf["MaximumRetryAttempts"], conf["MaximumEventAgeInSeconds"]) == (1, 900), (
        f"async settings read {(conf['MaximumRetryAttempts'], conf['MaximumEventAgeInSeconds'])!r}")
    assert conf["FunctionArn"].endswith(f":function:{plain}:$LATEST"), (
        "the configuration is not on the function's $LATEST")

    # Break one thing: the same template with Tags on the settings.
    tagged = ctx.unique_name("sim2real-xsvc-eictag-bad-")
    plan = cfn.create_change_set(
        StackName=tagged, ChangeSetName=ctx.unique_name("sim2real-eictag-"),
        ChangeSetType="CREATE", TemplateBody=_body(tagged, True),
        Capabilities=["CAPABILITY_IAM"], Tags=_STAMP)
    ctx.on_cleanup(lambda sid=plan["StackId"]: _dispose(cfn, sid))
    cs = _planned(cfn, plan["Id"])
    assert (cs["Status"], cs["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"the tagged plan reads {(cs['Status'], cs['ExecutionStatus'])!r}")
    errors = _plan_errors(cfn, plan["Id"])
    expected = [("AsyncSettings", "PROPERTY_VALIDATION", "FAIL",
                 "/Resources/AsyncSettings/Properties/Tags")]
    assert errors == expected, f"plan validation errors {errors!r}, expected {expected!r}"
    code, msg = _refusal_of(lambda: cfn.execute_change_set(ChangeSetName=plan["Id"]))
    assert code == "InvalidChangeSetStatus" and msg.startswith("ChangeSet [") and msg.endswith(
        "] cannot be executed in its current status of [FAILED]"), (
        f"running the failed plan answered {code!r}: {msg!r}")

    # Absent: the tagged stack's function, and so its settings, never existed.
    status = cfn.describe_stacks(StackName=plan["StackId"])["Stacks"][0]["StackStatus"]
    assert status == "REVIEW_IN_PROGRESS", f"the refused stack reads {status!r}"
    code, msg = _refusal_of(lambda: lam.get_function_event_invoke_config(
        FunctionName=tagged, Qualifier="$LATEST"))
    assert code == "ResourceNotFoundException" and msg.startswith(
        "The function arn:") and msg.endswith(
        f":function:{tagged}:$LATEST doesn't have an EventInvokeConfig"), (
        f"reading the refused settings answered {code!r}: {msg!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
