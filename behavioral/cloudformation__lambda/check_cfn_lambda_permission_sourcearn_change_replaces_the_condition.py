"""cfn-lambda-permission-sourcearn-change-replaces-the-condition."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-lambda-permission-sourcearn-change-replaces-the-condition"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_STACK_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = "def handler(event, context):\n    return {'seen': True}\n"
_SETTLE_S = 420.0
_INVOKER = "events.amazonaws.com"


def _template(function_name: str, rule_name: str) -> str:
    """Role, function and a Permission letting EventBridge rule ``rule_name`` of this account
    invoke it; the rule itself is never created, only named as the condition."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Role": {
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
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["Role", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "MemorySize": 128,
                },
            },
            "RuleInvoke": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {
                    "FunctionName": {"Fn::GetAtt": ["Fn", "Arn"]},
                    "Principal": _INVOKER,
                    "Action": "lambda:InvokeFunction",
                    "SourceAccount": {"Ref": "AWS::AccountId"},
                    "SourceArn": {"Fn::Sub": (
                        "arn:${AWS::Partition}:events:${AWS::Region}:${AWS::AccountId}:rule/"
                        + rule_name
                    )},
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


def _physical_id(cfn, stack_id: str) -> str:
    return cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="RuleInvoke",
    )["StackResourceDetail"]["PhysicalResourceId"]


def _sole_statement(lam, function_name: str, sid: str) -> dict:
    """Poll the function policy until its only statement has Sid ``sid``, and return it."""
    deadline = time.monotonic() + 60.0
    while True:
        statements = json.loads(lam.get_policy(FunctionName=function_name)["Policy"])["Statement"]
        if [s["Sid"] for s in statements] == [sid]:
            return statements[0]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the function policy holds {len(statements)} statement(s), "
                f"{sum(s['Sid'] == sid for s in statements)} with the stack's current Sid; "
                "expected exactly that one"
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
    """SourceArn on an AWS::Lambda::Permission is create-only: changing the rule it names plans a
    replacement, and the policy's only statement then conditions on the new rule ARN.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-xsvc-permsrc-fn-")
    stack_name = ctx.unique_name("sim2real-xsvc-permsrc-stk-")
    rule_a = ctx.unique_name("sim2real-permsrc-a-")
    rule_b = ctx.unique_name("sim2real-permsrc-b-")
    arn_of = {r: f"arn:aws:events:{ctx.region}:{ctx.account}:rule/{r}" for r in (rule_a, rule_b)}

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(fn_name, rule_a),
        Capabilities=["CAPABILITY_IAM"], Tags=_STACK_TAGS,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    status = _wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}, expected CREATE_COMPLETE: {_failure_rows(cfn, stack_id)!r}"
    )
    first_id = _physical_id(cfn, stack_id)
    first = _sole_statement(lam, fn_name, first_id)
    want_condition = {"StringEquals": {"AWS:SourceAccount": ctx.account},
                      "ArnLike": {"AWS:SourceArn": arn_of[rule_a]}}
    assert (first["Principal"], first["Condition"]) == ({"Service": _INVOKER}, want_condition), (
        f"the created statement reads principal {first['Principal']!r} with condition "
        f"{first.get('Condition')!r}, expected {_INVOKER!r} and {want_condition!r}"
    )

    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-permsrc-cs-"),
        ChangeSetType="UPDATE", TemplateBody=_template(fn_name, rule_b),
        Capabilities=["CAPABILITY_IAM"], Tags=_STACK_TAGS,
    )["Id"]
    cs = _wait_change_set(cfn, cs_id)
    assert cs["Status"] == "CREATE_COMPLETE", f"the change set ended {cs['Status']!r}"
    planned = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"] for c in cs["Changes"]}
    assert sorted(planned) == ["RuleInvoke"], (
        f"changing SourceArn plans changes to {sorted(planned)!r}, expected only RuleInvoke"
    )
    change = planned["RuleInvoke"]
    assert (change["Action"], change.get("Replacement")) == ("Modify", "True"), (
        f"the RuleInvoke change is {(change['Action'], change.get('Replacement'))!r}, "
        "expected ('Modify', 'True')"
    )
    recreation = {d["Target"].get("Name"): d["Target"].get("RequiresRecreation")
                  for d in change["Details"] if d["Target"].get("Attribute") == "Properties"}
    assert recreation.get("SourceArn") == "Always", (
        f"property recreation flags are {recreation!r}, expected SourceArn: 'Always'"
    )

    cfn.execute_change_set(ChangeSetName=cs_id)
    status = _wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"executing the change set ended {status!r}: {_failure_rows(cfn, stack_id)!r}"
    )
    second_id = _physical_id(cfn, stack_id)
    assert second_id != first_id, "the permission kept its physical id across a SourceArn change"
    second = _sole_statement(lam, fn_name, second_id)
    want_condition["ArnLike"]["AWS:SourceArn"] = arn_of[rule_b]
    assert second["Condition"] == want_condition, (
        f"the replacement statement conditions on {second.get('Condition')!r}, "
        f"expected {want_condition!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
