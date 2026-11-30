"""cfn-lambda-url-cors-empty-allow-header-update-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-url-cors-empty-allow-header-update-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_STACK_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'ok'}\n"
_ORIGIN = "https://app.example.com"
_FIRST = ["x-trace-token"]
_SECOND = ["x-trace-token", "x-request-id"]
_SETTLE_S = 420.0


def _template(function_name: str, allow_headers: list) -> str:
    """Role, function and an AWS_IAM function URL whose CORS allows ``allow_headers``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }],
                    },
                },
            },
            "Handler": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "MemorySize": 128,
                    "Timeout": 5,
                },
            },
            "HandlerUrl": {
                "Type": "AWS::Lambda::Url",
                "Properties": {
                    "TargetFunctionArn": {"Fn::GetAtt": ["Handler", "Arn"]},
                    "AuthType": "AWS_IAM",
                    "Cors": {
                        "AllowOrigins": [_ORIGIN],
                        "AllowMethods": ["GET"],
                        "AllowHeaders": allow_headers,
                    },
                },
            },
        },
    })


def _error(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _wait_stack(cfn, stack_id: str) -> str:
    deadline = time.monotonic() + _SETTLE_S
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {_SETTLE_S:.0f}s")
        time.sleep(5)


def _wait_change_set(cfn, change_set_id: str) -> dict:
    deadline = time.monotonic() + 180.0
    while True:
        cs = cfn.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after 180s")
        time.sleep(3)


def _failure_rows(cfn, stack_id: str) -> list:
    rows = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        rows += [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
                 for e in page["StackEvents"] if e["ResourceStatus"].endswith("FAILED")]
    return rows


def _validation_rows(cfn, change_set_id: str) -> list:
    """Sorted (logical id, validation name, status, failure mode, path) of the change set."""
    rows = []
    for page in cfn.get_paginator("describe_events").paginate(ChangeSetName=change_set_id):
        rows += [(e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
                  e.get("ValidationFailureMode"), e.get("ValidationPath"))
                 for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"]
    return sorted(rows)


def _delete_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS"):
        _wait_stack(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    end = _wait_stack(cfn, stack_id)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}: {_failure_rows(cfn, stack_id)!r}")


def _allow_headers(lam, function_name: str) -> list:
    return lam.get_function_url_config(FunctionName=function_name).get("Cors", {}).get("AllowHeaders")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """An AWS::Lambda::Url update whose Cors AllowHeaders holds an empty string fails change-set
    validation and leaves the live URL's CORS untouched; a non-empty header list updates it.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-xsvc-urlhdr-fn-")
    stack_name = ctx.unique_name("sim2real-xsvc-urlhdr-stk-")

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(fn_name, _FIRST),
        Capabilities=["CAPABILITY_IAM"], Tags=_STACK_TAGS,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    status = _wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}, expected CREATE_COMPLETE: {_failure_rows(cfn, stack_id)!r}"
    )
    got = _allow_headers(lam, fn_name)
    assert got == _FIRST, f"the deployed URL allows headers {got!r}, expected {_FIRST!r}"

    # Break one thing: a single empty header name.
    bad = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-urlhdr-bad-"),
        ChangeSetType="UPDATE", TemplateBody=_template(fn_name, [""]),
        Capabilities=["CAPABILITY_IAM"], Tags=_STACK_TAGS,
    )["Id"]
    cs = _wait_change_set(cfn, bad)
    assert (cs["Status"], cs["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"the empty-header change set reads {(cs['Status'], cs['ExecutionStatus'])!r}, "
        f"expected ('FAILED', 'UNAVAILABLE')"
    )
    rows = _validation_rows(cfn, bad)
    want_rows = [("HandlerUrl", "PROPERTY_VALIDATION", "FAILED", "FAIL",
                  "/Resources/HandlerUrl/Properties/Cors/AllowHeaders/0")]
    assert rows == want_rows, f"validation events {rows!r}, expected {want_rows!r}"
    got = _error(lambda: cfn.execute_change_set(ChangeSetName=bad))
    want = ("InvalidChangeSetStatus",
            f"ChangeSet [{bad}] cannot be executed in its current status of [FAILED]")
    assert got == want, f"executing the failed change set answered {got!r}, expected {want!r}"

    # The effect is absent: the stack and the live URL keep their previous state.
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert status == "CREATE_COMPLETE", f"a failed change set moved the stack to {status!r}"
    got = _allow_headers(lam, fn_name)
    assert got == _FIRST, f"after the refused update the URL allows {got!r}, expected {_FIRST!r}"

    # The legal neighbour: a non-empty header list updates the URL in place.
    good = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-urlhdr-ok-"),
        ChangeSetType="UPDATE", TemplateBody=_template(fn_name, _SECOND),
        Capabilities=["CAPABILITY_IAM"], Tags=_STACK_TAGS,
    )["Id"]
    cs = _wait_change_set(cfn, good)
    assert cs["Status"] == "CREATE_COMPLETE", (
        f"the valid change set ended {cs['Status']!r}: {_validation_rows(cfn, good)!r}"
    )
    changes = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
                c["ResourceChange"].get("Replacement")) for c in cs["Changes"]]
    assert changes == [("HandlerUrl", "Modify", "False")], (
        f"the valid change set plans {changes!r}, expected an in-place HandlerUrl modify"
    )
    cfn.execute_change_set(ChangeSetName=good)
    status = _wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"executing the valid change set ended {status!r}: {_failure_rows(cfn, stack_id)!r}"
    )
    got = _allow_headers(lam, fn_name)
    assert got == _SECOND, f"after the valid update the URL allows {got!r}, expected {_SECOND!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
