"""cfn-lambda-permission-function-name-change-replaces-the-statement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-permission-function-name-change-replaces-the-statement"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_SOURCE = "def handler(event, context):\n    return event\n"
_WAIT_S = 300.0


def _function(name: str) -> dict:
    return {
        "Type": "AWS::Lambda::Function",
        "Properties": {
            "FunctionName": name,
            "Runtime": "python3.13",
            "Handler": "index.handler",
            "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
            "Code": {"ZipFile": _SOURCE},
            "Tags": [_TAG],
        },
    }


def _template(first: str, second: str, target: str) -> str:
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
            "First": _function(first),
            "Second": _function(second),
            "Grant": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {
                    "FunctionName": {"Ref": target},
                    "Action": "lambda:InvokeFunction",
                    "Principal": "s3.amazonaws.com",
                    "SourceAccount": {"Ref": "AWS::AccountId"},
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


def _statements(lam, fn: str) -> list[dict]:
    return json.loads(lam.get_policy(FunctionName=fn)["Policy"])["Statement"]


def _grant_physical_id(cfn, stack_id: str) -> str:
    return cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Grant"
    )["StackResourceDetail"]["PhysicalResourceId"]


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Pointing an AWS::Lambda::Permission at another function is a replacement: the change set
    says so, the update mints a new resource, and the grant leaves the old function's resource
    policy for the new one's.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    first = ctx.unique_name("sim2real-xsvc-permmv-a-")
    second = ctx.unique_name("sim2real-xsvc-permmv-b-")
    cs_id, stack_id = _change_set(ctx, cfn, ctx.unique_name("sim2real-xsvc-permmv-"),
                                  _template(first, second, "First"))
    cs = _settled_change_set(cfn, cs_id)
    assert cs["Status"] == "CREATE_COMPLETE", (
        f"the create change set ended {cs['Status']!r}: {_validation_errors(cfn, cs_id)!r}"
    )
    cfn.execute_change_set(ChangeSetName=cs_id)
    stack = _settled_stack(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the stack ended {stack['StackStatus']!r}, expected CREATE_COMPLETE"
    )
    before = _grant_physical_id(cfn, stack_id)
    on_first = _statements(lam, first)
    assert [(s["Principal"], s["Action"]) for s in on_first] == [
        ({"Service": "s3.amazonaws.com"}, "lambda:InvokeFunction")
    ], f"the first function's policy should hold the one S3 grant, holds {on_first!r}"
    no_policy = ("ResourceNotFoundException", "The resource you requested does not exist.")
    got = _refusal(lambda: lam.get_policy(FunctionName=second))
    assert got == no_policy, (
        f"the second function must start with no resource policy; GetPolicy gave {got!r}"
    )

    update = cfn.create_change_set(
        StackName=stack_id, ChangeSetName="sim2real-retarget", ChangeSetType="UPDATE",
        TemplateBody=_template(first, second, "Second"), Capabilities=["CAPABILITY_IAM"],
        Tags=[_TAG],
    )["Id"]
    cs = _settled_change_set(cfn, update)
    assert cs["Status"] == "CREATE_COMPLETE", f"the update change set ended {cs['Status']!r}"
    changes = [
        (c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
         c["ResourceChange"].get("Replacement"))
        for c in cs["Changes"]
    ]
    assert changes == [("Grant", "Modify", "True")], (
        f"retargeting the permission must replace Grant and touch nothing else, got {changes!r}"
    )
    details = [
        (d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
        for d in cs["Changes"][0]["ResourceChange"]["Details"]
        if d["Target"].get("Attribute") == "Properties"
    ]
    assert ("FunctionName", "Always") in details, (
        f"FunctionName must be reported as always requiring recreation, details were {details!r}"
    )

    cfn.execute_change_set(ChangeSetName=update)
    stack = _settled_stack(cfn, stack_id)
    assert stack["StackStatus"] == "UPDATE_COMPLETE", (
        f"the retargeting update ended {stack['StackStatus']!r}, expected UPDATE_COMPLETE"
    )
    after = _grant_physical_id(cfn, stack_id)
    assert after != before, "a replaced permission must get a new physical id, it kept its old one"
    on_second = _statements(lam, second)
    assert [(s["Principal"], s["Action"]) for s in on_second] == [
        ({"Service": "s3.amazonaws.com"}, "lambda:InvokeFunction")
    ], f"the second function's policy should now hold the S3 grant, holds {on_second!r}"
    got = _refusal(lambda: lam.get_policy(FunctionName=first))
    assert got == no_policy, (
        f"the replaced grant must be gone from the first function; GetPolicy gave {got!r}, "
        f"expected {no_policy!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
