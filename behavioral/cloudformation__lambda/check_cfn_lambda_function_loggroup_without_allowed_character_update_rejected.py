"""cfn-lambda-function-loggroup-without-allowed-character-update-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-lambda-function-loggroup-without-allowed-character-update-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SETTLE_S = 600.0  # a role plus a function create, update or delete
_SOURCE = "def handler(event, context):\n    return len(event)\n"
# The schema's LogGroup pattern is unanchored, so only a value with no character from
# [.-_/#A-Za-z0-9] at all fails it.
_NO_ALLOWED_CHARACTER = "@:@"


def _doc(function_name: str, log_group: str) -> str:
    """A role and a zip function sending its logs to ``log_group``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Role": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function_name, "Runtime": "python3.13",
                "Handler": "index.handler", "Role": {"Fn::GetAtt": ["Role", "Arn"]},
                "Code": {"ZipFile": _SOURCE}, "LoggingConfig": {"LogGroup": log_group}}},
        },
    })


def _quiet_status(cfn, stack_id: str) -> str:
    """Wait out any in-progress operation and return the stack status it ended in."""
    give_up = time.monotonic() + _SETTLE_S
    while True:
        now = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not now.endswith("_IN_PROGRESS"):
            return now
        if time.monotonic() > give_up:
            raise AssertionError(f"stack never left {now!r} within {_SETTLE_S:.0f}s")
        time.sleep(3)


def _tear_down(cfn, stack_id: str) -> None:
    """Delete the stack by id unless already gone; raise if it does not reach DELETE_COMPLETE."""
    if _quiet_status(cfn, stack_id) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    outcome = _quiet_status(cfn, stack_id)
    if outcome != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete reached {outcome!r}")


def _validation_rows(cfn, stack_id: str) -> list[tuple]:
    """(resource, validation name, status, failure mode, path) per VALIDATION_ERROR, sorted."""
    found, token = [], None
    while True:
        page = cfn.describe_events(StackName=stack_id, **({"NextToken": token} if token else {}))
        found += [(e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
                   e.get("ValidationFailureMode"), e.get("ValidationPath"))
                  for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"]
        token = page.get("NextToken")
        if not token:
            return sorted(found)


def _fn_events(cfn, stack_id: str) -> list[str]:
    """ResourceStatus of every Fn stack event, oldest first."""
    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    return [e["ResourceStatus"] for page in pages for e in page["StackEvents"]
            if e["LogicalResourceId"] == "Fn"][::-1]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A function's LoggingConfig.LogGroup built from letters, digits and . - _ / # deploys; a stack
    update to a LogGroup holding none of those characters fails property validation unapplied.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    stack = ctx.unique_name("sim2real-xsvc-lgchars-")
    function_name = ctx.unique_name("sim2real-xsvc-lgchars-fn-")
    # Every character class the pattern admits, so the control is the refused value's neighbour.
    good_group = f"/sim2real/{function_name}/Logs_v1.0#a"

    stack_id = cfn.create_stack(StackName=stack, TemplateBody=_doc(function_name, good_group),
                                Capabilities=["CAPABILITY_IAM"],
                                Tags=[{"Key": "sim2real", "Value": stack}])["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _tear_down(cfn, sid))
    status = _quiet_status(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack with LogGroup {good_group!r} ended {status!r}"

    logging = lam.get_function_configuration(FunctionName=function_name)["LoggingConfig"]
    assert logging.get("LogGroup") == good_group, (
        f"LoggingConfig after create: {logging!r}, expected LogGroup {good_group!r}")

    fn_before = len(_fn_events(cfn, stack_id))
    cfn.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                     TemplateBody=_doc(function_name, _NO_ALLOWED_CHARACTER))
    status = _quiet_status(cfn, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"update to LogGroup {_NO_ALLOWED_CHARACTER!r} ended {status!r}")
    rows = _validation_rows(cfn, stack_id)
    expected = [("Fn", "PROPERTY_VALIDATION", "FAILED", "FAIL",
                 "/Resources/Fn/Properties/LoggingConfig/LogGroup")]
    assert rows == expected, f"validation errors: expected {expected!r}, got {rows!r}"
    new_fn_events = _fn_events(cfn, stack_id)[fn_before:]
    assert new_fn_events == [], f"Fn was updated during the refused update: {new_fn_events!r}"

    still = lam.get_function_configuration(FunctionName=function_name)["LoggingConfig"]
    assert still.get("LogGroup") == good_group, (
        f"LoggingConfig after the refused update: {still!r}, expected LogGroup {good_group!r}")

    _tear_down(cfn, stack_id)
    left = [f["FunctionName"] for p in lam.get_paginator("list_functions").paginate()
            for f in p["Functions"] if f["FunctionName"] == function_name]
    assert left == [], f"function still listed after stack delete: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
