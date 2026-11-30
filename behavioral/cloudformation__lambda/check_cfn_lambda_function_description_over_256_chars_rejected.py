"""cfn-lambda-function-description-over-256-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-function-description-over-256-chars-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_LIMIT = 256
_TAG = {"Key": "sim2real", "Value": CHECK}
_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"
_WAIT_S = 300.0


def _description(length: int) -> str:
    """A deterministic printable description of exactly ``length`` characters."""
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(alphabet[i % len(alphabet)] for i in range(length))


def _template(fn_name: str, description: str) -> str:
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
                    "Tags": [_TAG],
                },
            },
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Description": description,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "Tags": [_TAG],
                },
            },
        },
    })


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _stack_gone(cfn, stack_id: str) -> None:
    """Delete the stack and wait until it reads DELETE_COMPLETE; any other end raises."""
    try:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if status == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + _WAIT_S
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack teardown ended at {status!r}")
        time.sleep(3)


def _change_set(ctx, cfn, stack: str, body: str) -> tuple[str, str]:
    """Open a CREATE change set; returns (change set id, stack id) with the stack's delete registered."""
    resp = cfn.create_change_set(
        StackName=stack, ChangeSetName="sim2real-create", ChangeSetType="CREATE",
        TemplateBody=body, Capabilities=["CAPABILITY_IAM"], Tags=[_TAG],
    )
    ctx.on_cleanup(lambda sid=resp["StackId"]: _stack_gone(cfn, sid))
    return resp["Id"], resp["StackId"]


def _settled_change_set(cfn, cs_id: str) -> dict:
    deadline = time.monotonic() + _WAIT_S
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {_WAIT_S:.0f}s")
        time.sleep(3)


def _settled_stack(cfn, stack_id: str) -> dict:
    deadline = time.monotonic() + _WAIT_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {_WAIT_S:.0f}s")
        time.sleep(3)


def _validation_errors(cfn, cs_id: str) -> list[tuple]:
    """Each VALIDATION_ERROR event of the change set as (resource, name, path, status)."""
    found = []
    for page in cfn.get_paginator("describe_events").paginate(ChangeSetName=cs_id):
        for ev in page["OperationEvents"]:
            if ev.get("EventType") == "VALIDATION_ERROR":
                found.append((ev.get("LogicalResourceId"), ev.get("ValidationName"),
                              ev.get("ValidationPath"), ev.get("ValidationStatus")))
    return found


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """AWS::Lambda::Function caps Description at 256 characters: a template at the cap deploys a
    function carrying it verbatim, and one character more fails the change set's property
    validation on that path, so no function is ever created.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    at_cap = _description(_LIMIT)
    ok_fn = ctx.unique_name("sim2real-xsvc-desc-ok-")
    cs_id, ok_stack = _change_set(ctx, cfn, ctx.unique_name("sim2real-xsvc-desc-ok-"),
                                  _template(ok_fn, at_cap))
    cs = _settled_change_set(cfn, cs_id)
    assert cs["Status"] == "CREATE_COMPLETE", (
        f"a {_LIMIT}-character Description must pass validation, change set ended "
        f"{cs['Status']!r}: {_validation_errors(cfn, cs_id)!r}"
    )
    cfn.execute_change_set(ChangeSetName=cs_id)
    stack = _settled_stack(cfn, ok_stack)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the at-cap stack ended {stack['StackStatus']!r}, expected CREATE_COMPLETE"
    )
    got = lam.get_function_configuration(FunctionName=ok_fn)["Description"]
    assert got == at_cap, (
        f"Lambda holds a {len(got)}-character Description, expected the {_LIMIT}-character one "
        f"the template declared"
    )

    bad_fn = ctx.unique_name("sim2real-xsvc-desc-bad-")
    cs_id, bad_stack = _change_set(ctx, cfn, ctx.unique_name("sim2real-xsvc-desc-bad-"),
                                   _template(bad_fn, _description(_LIMIT + 1)))
    cs = _settled_change_set(cfn, cs_id)
    assert cs["Status"] == "FAILED", (
        f"a {_LIMIT + 1}-character Description must fail validation, change set ended "
        f"{cs['Status']!r}"
    )
    errors = _validation_errors(cfn, cs_id)
    assert errors == [("Fn", "PROPERTY_VALIDATION", "/Resources/Fn/Properties/Description",
                       "FAILED")], (
        f"expected one failed property validation at Fn's Description, got {errors!r}"
    )
    resources = cfn.list_stack_resources(StackName=bad_stack)["StackResourceSummaries"]
    assert resources == [], f"the refused stack holds resources: {resources!r}"
    got = _refusal(lambda: lam.get_function(FunctionName=bad_fn))
    want = ("ResourceNotFoundException",
            f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{bad_fn}")
    assert got == want, f"the refused function must not exist; GetFunction gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
