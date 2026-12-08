"""deploy-event-invoke-config-move-onto-configured-function-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-event-invoke-config-move-onto-configured-function-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_CODE = "def handler(event, context):\n    return {'seen': event}\n"


def _function(role: str) -> dict:
    return {"Type": "AWS::Lambda::Function", "Properties": {
        "Runtime": "python3.13", "Handler": "index.handler", "Timeout": 10,
        "Role": {"Fn::GetAtt": [role, "Arn"]}, "Code": {"ZipFile": _CODE}, "Tags": _MARK}}


def _template(target: str, occupied: bool) -> str:
    """Two functions, a config attached to ``target`` and, when ``occupied``, one held by Second."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"}}]}
    resources = {
        "RunRole": {"Type": "AWS::IAM::Role",
                    "Properties": {"AssumeRolePolicyDocument": trust, "Tags": _MARK}},
        "First": _function("RunRole"),
        "Second": _function("RunRole"),
        "Moving": {"Type": "AWS::Lambda::EventInvokeConfig", "Properties": {
            "FunctionName": {"Ref": target}, "Qualifier": "$LATEST",
            "MaximumRetryAttempts": 1, "MaximumEventAgeInSeconds": 420}},
    }
    if occupied:
        resources["Resident"] = {"Type": "AWS::Lambda::EventInvokeConfig", "Properties": {
            "FunctionName": {"Ref": "Second"}, "Qualifier": "$LATEST",
            "MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 90}}
    return json.dumps({"Resources": resources, "Outputs": {
        "First": {"Value": {"Ref": "First"}}, "Second": {"Value": {"Ref": "Second"}}}})


def _settled(cf, stack_id: str, budget_s: float = 600.0) -> dict:
    """The stack once no operation is in progress on it."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(2)


def _remove_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    final = _settled(cf, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack deletion finished as {final!r}")


def _no_config(got: tuple, function: str) -> None:
    """Assert the not-found refusal that names the function's $LATEST ARN in its fixed framing."""
    code, message = got
    assert code == "ResourceNotFoundException", f"expected ResourceNotFoundException, got {code!r}"
    framed = (message.startswith("The function arn:aws:lambda:")
              and message.endswith(":$LATEST doesn't have an EventInvokeConfig"))
    assert framed and f":function:{function}:" in message, (
        f"the not-found message does not frame the function's $LATEST ARN: {message!r}")


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _settings(lam, fn: str) -> tuple:
    cfg = lam.get_function_event_invoke_config(FunctionName=fn, Qualifier="$LATEST")
    return cfg["MaximumRetryAttempts"], cfg["MaximumEventAgeInSeconds"]


def _failed_resources(cf, stack_id: str) -> list:
    """(logical id, type) of each resource the stack's events record as failed."""
    out = set()
    for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        for event in page["StackEvents"]:
            if event["ResourceStatus"] in ("CREATE_FAILED", "UPDATE_FAILED"):
                out.add((event["LogicalResourceId"], event["ResourceType"]))
    return sorted(out)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Retargeting an AWS::Lambda::EventInvokeConfig onto a function whose $LATEST already has one
    fails and rolls back, leaving both configs as they were; once that one is removed the same move succeeds.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-eventinvokeconfig.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    stack_id = cf.create_stack(StackName=ctx.unique_name("sim2real-xsvc-eicto-"),
                               TemplateBody=_template("First", True),
                               Capabilities=["CAPABILITY_IAM"], Tags=_MARK)["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cf, stack_id))
    created = _settled(cf, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", f"create ended {created['StackStatus']!r}"
    names = {o["OutputKey"]: o["OutputValue"] for o in created["Outputs"]}
    assert (_settings(lam, names["First"]), _settings(lam, names["Second"])) == ((1, 420), (0, 90)), (
        "the two configs do not read as deployed")

    cf.update_stack(StackName=stack_id, TemplateBody=_template("Second", True),
                    Capabilities=["CAPABILITY_IAM"])
    blocked = _settled(cf, stack_id)
    assert blocked["StackStatus"] == "UPDATE_ROLLBACK_COMPLETE", (
        f"moving onto an occupied function ended {blocked['StackStatus']!r}")
    failed = _failed_resources(cf, stack_id)
    assert failed == [("Moving", "AWS::Lambda::EventInvokeConfig")], f"failed resources: {failed!r}"
    assert _settings(lam, names["First"]) == (1, 420), (
        f"after the rollback the first function reads {_settings(lam, names['First'])!r}")
    assert _settings(lam, names["Second"]) == (0, 90), (
        f"after the rollback the occupied function reads {_settings(lam, names['Second'])!r}")

    cf.update_stack(StackName=stack_id, TemplateBody=_template("First", False),
                    Capabilities=["CAPABILITY_IAM"])
    freed = _settled(cf, stack_id)
    assert freed["StackStatus"] == "UPDATE_COMPLETE", f"removing the resident ended {freed['StackStatus']!r}"
    vacated = _refusal(lambda: _settings(lam, names["Second"]))
    _no_config(vacated, names["Second"])
    cf.update_stack(StackName=stack_id, TemplateBody=_template("Second", False),
                    Capabilities=["CAPABILITY_IAM"])
    moved = _settled(cf, stack_id)
    assert moved["StackStatus"] == "UPDATE_COMPLETE", f"the freed move ended {moved['StackStatus']!r}"
    assert _settings(lam, names["Second"]) == (1, 420), (
        f"after the freed move the second function reads {_settings(lam, names['Second'])!r}")
    left = _refusal(lambda: _settings(lam, names["First"]))
    _no_config(left, names["First"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
