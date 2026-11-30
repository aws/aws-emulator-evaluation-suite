"""cfn-lambda-permission-action-change-replaces-the-statement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-permission-action-change-replaces-the-statement"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_STACK_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = "def handler(event, context):\n    return event\n"
_SETTLE_S = 420.0
_BEFORE = "lambda:InvokeFunction"
_AFTER = "lambda:GetFunction"


def _template(function_name: str, action: str) -> str:
    """Role, function and one AWS::Lambda::Permission granting this account ``action``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Exec": {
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
            "Target": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["Exec", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "MemorySize": 128,
                },
            },
            "Grant": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {
                    "FunctionName": {"Ref": "Target"},
                    "Principal": {"Ref": "AWS::AccountId"},
                    "Action": action,
                },
            },
        },
    })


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


def _grant_id(cfn, stack_id: str) -> str:
    return cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Grant")["StackResourceDetail"]["PhysicalResourceId"]


def _statements(lam, function_name: str, want_sids: set) -> dict:
    """The policy's statements by Sid, polled until the Sid set equals ``want_sids``."""
    deadline = time.monotonic() + 60.0
    while True:
        policy = json.loads(lam.get_policy(FunctionName=function_name)["Policy"])
        by_sid = {s["Sid"]: s for s in policy["Statement"]}
        if set(by_sid) == want_sids:
            return by_sid
        if time.monotonic() > deadline:
            raise AssertionError(
                f"function policy holds {len(by_sid)} statement(s) whose Sids are not the "
                f"{len(want_sids)} expected: unexpected={sorted(set(by_sid) - want_sids)!r}"
            )
        time.sleep(3)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Action on an AWS::Lambda::Permission is create-only: changing it plans a replacement, and
    the function policy ends with one new statement granting the new action and the old one gone.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-xsvc-permact-fn-")
    stack_name = ctx.unique_name("sim2real-xsvc-permact-stk-")
    principal = {"AWS": f"arn:aws:iam::{ctx.account}:root"}

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(fn_name, _BEFORE),
        Capabilities=["CAPABILITY_IAM"], Tags=_STACK_TAGS,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    status = _wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}, expected CREATE_COMPLETE: {_failure_rows(cfn, stack_id)!r}"
    )
    old_id = _grant_id(cfn, stack_id)
    first = _statements(lam, fn_name, {old_id})[old_id]
    assert (first["Action"], first["Principal"]) == (_BEFORE, principal), (
        f"the created statement grants {(first['Action'], first['Principal'])!r}, "
        f"expected {(_BEFORE, principal)!r}"
    )

    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-permact-cs-"),
        ChangeSetType="UPDATE", TemplateBody=_template(fn_name, _AFTER),
        Capabilities=["CAPABILITY_IAM"], Tags=_STACK_TAGS,
    )["Id"]
    cs = _wait_change_set(cfn, cs_id)
    assert cs["Status"] == "CREATE_COMPLETE", f"the change set ended {cs['Status']!r}"
    changes = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
                c["ResourceChange"].get("Replacement")) for c in cs["Changes"]]
    assert changes == [("Grant", "Modify", "True")], (
        f"changing Action plans {changes!r}, expected [('Grant', 'Modify', 'True')]"
    )
    details = [(d["Target"].get("Attribute"), d["Target"].get("Name"),
                d["Target"].get("RequiresRecreation"))
               for d in cs["Changes"][0]["ResourceChange"]["Details"]]
    assert ("Properties", "Action", "Always") in details, (
        f"the Grant change details are {details!r}, expected Action to require recreation always"
    )

    cfn.execute_change_set(ChangeSetName=cs_id)
    status = _wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"executing the change set ended {status!r}: {_failure_rows(cfn, stack_id)!r}"
    )
    new_id = _grant_id(cfn, stack_id)
    assert new_id != old_id, "the Grant kept its physical id across a create-only property change"
    after = _statements(lam, fn_name, {new_id})[new_id]
    assert (after["Action"], after["Principal"]) == (_AFTER, principal), (
        f"the replacement statement grants {(after['Action'], after['Principal'])!r}, "
        f"expected {(_AFTER, principal)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
