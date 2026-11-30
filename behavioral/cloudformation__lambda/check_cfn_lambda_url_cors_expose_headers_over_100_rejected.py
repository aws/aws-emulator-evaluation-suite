"""cfn-lambda-url-cors-expose-headers-over-100-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-url-cors-expose-headers-over-100-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_LIMIT = 100
_TAG = {"Key": "sim2real", "Value": CHECK}
_SOURCE = "def handler(event, context):\n    return {'statusCode': 204}\n"
_WAIT_S = 300.0


def _headers(count: int) -> list[str]:
    return [f"x-expose-{i:03d}" for i in range(count)]


def _template(fn_name: str, expose: list[str]) -> str:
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
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "Tags": [_TAG],
                },
            },
            "Url": {
                "Type": "AWS::Lambda::Url",
                "Properties": {
                    "TargetFunctionArn": {"Fn::GetAtt": ["Fn", "Arn"]},
                    "AuthType": "AWS_IAM",
                    "Cors": {
                        "AllowOrigins": ["https://app.example.com"],
                        "AllowMethods": ["GET"],
                        "ExposeHeaders": expose,
                    },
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
    """AWS::Lambda::Url holds at most 100 Cors ExposeHeaders: 100 deploy a URL whose CORS
    configuration exposes all of them, and 101 fail the change set's property validation on
    that path, so the function never gets a URL.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    at_cap = _headers(_LIMIT)
    ok_fn = ctx.unique_name("sim2real-xsvc-urlexp-ok-")
    cs_id, ok_stack = _change_set(ctx, cfn, ctx.unique_name("sim2real-xsvc-urlexp-ok-"),
                                  _template(ok_fn, at_cap))
    cs = _settled_change_set(cfn, cs_id)
    assert cs["Status"] == "CREATE_COMPLETE", (
        f"{_LIMIT} ExposeHeaders must pass validation, change set ended {cs['Status']!r}: "
        f"{_validation_errors(cfn, cs_id)!r}"
    )
    cfn.execute_change_set(ChangeSetName=cs_id)
    stack = _settled_stack(cfn, ok_stack)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the at-cap stack ended {stack['StackStatus']!r}, expected CREATE_COMPLETE"
    )
    cfg = lam.get_function_url_config(FunctionName=ok_fn)
    assert cfg["AuthType"] == "AWS_IAM", f"the URL's AuthType is {cfg['AuthType']!r}, expected AWS_IAM"
    exposed = cfg["Cors"]["ExposeHeaders"]
    assert sorted(h.lower() for h in exposed) == at_cap, (
        f"the URL exposes {len(exposed)} headers, expected the {_LIMIT} the template declared: "
        f"{exposed[:5]!r}..."
    )

    bad_fn = ctx.unique_name("sim2real-xsvc-urlexp-bad-")
    cs_id, bad_stack = _change_set(ctx, cfn, ctx.unique_name("sim2real-xsvc-urlexp-bad-"),
                                   _template(bad_fn, _headers(_LIMIT + 1)))
    cs = _settled_change_set(cfn, cs_id)
    assert cs["Status"] == "FAILED", (
        f"{_LIMIT + 1} ExposeHeaders must fail validation, change set ended {cs['Status']!r}"
    )
    errors = _validation_errors(cfn, cs_id)
    assert errors == [("Url", "PROPERTY_VALIDATION", "/Resources/Url/Properties/Cors/ExposeHeaders",
                       "FAILED")], (
        f"expected one failed property validation at Url's Cors ExposeHeaders, got {errors!r}"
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
