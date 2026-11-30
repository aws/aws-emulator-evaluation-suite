"""deploy-lambda-permission-source-account-change-replaces-statement."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-lambda-permission-source-account-change-replaces-statement"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_HANDLER = "def handler(event, context):\n    return {'seen': True}\n"


def _stack_status(cfn, stack_id: str, wanted=_SETTLED, budget_s: float = 420.0) -> str:
    """Read DescribeStacks every 3 s until the stack reaches one of ``wanted``."""
    give_up = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in wanted:
            return status
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f} s")
        time.sleep(3)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; any other end raises."""
    status = _stack_status(cfn, stack_id)
    if status == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    status = _stack_status(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, 600.0)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _deploy(ctx, cfn, name: str, body: dict) -> str:
    """CreateStack carrying the sim2real tag; its delete is registered before the call returns."""
    held: dict = {}

    def undo() -> None:
        if "id" in held:
            _remove_stack(cfn, held["id"])

    ctx.on_cleanup(undo)
    held["id"] = cfn.create_stack(
        StackName=name, TemplateBody=json.dumps(body), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": name}],
    )["StackId"]
    return held["id"]


def _change_set_status(cfn, cs_id: str, budget_s: float = 300.0) -> dict:
    """Read DescribeChangeSet every 3 s until it leaves the pending states; return the answer."""
    give_up = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(ChangeSetName=cs_id)
        if desc["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return desc
        if time.monotonic() > give_up:
            raise AssertionError(f"change set still {desc['Status']!r} after {budget_s:.0f} s")
        time.sleep(3)


def _statements(lam, function_name: str) -> list:
    """The function's resource-policy statements as GetPolicy returns them."""
    return json.loads(lam.get_policy(FunctionName=function_name)["Policy"])["Statement"]


def _template(function_name: str, rule_name: str, pin_account: bool) -> dict:
    """A role, a function and a Permission for one own-account rule, optionally account-pinned."""
    grant = {
        "FunctionName": {"Ref": "Callee"}, "Action": "lambda:InvokeFunction",
        "Principal": "events.amazonaws.com",
        "SourceArn": {"Fn::Sub":
            f"arn:${{AWS::Partition}}:events:${{AWS::Region}}:${{AWS::AccountId}}:rule/{rule_name}"},
    }
    if pin_account:
        grant["SourceAccount"] = {"Ref": "AWS::AccountId"}
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "CalleeRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Callee": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function_name, "Runtime": "python3.13",
                "Handler": "index.handler", "Role": {"Fn::GetAtt": ["CalleeRole", "Arn"]},
                "Code": {"ZipFile": _HANDLER}}},
            "Grant": {"Type": "AWS::Lambda::Permission", "Properties": grant},
        },
    }


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """SourceAccount is create-only on AWS::Lambda::Permission: adding it plans a replacement of the
    Permission alone, and executing it swaps the function's statement for a new one with the pin.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    stack = ctx.unique_name("sim2real-xsvc-permsrcacct-")
    fn = ctx.unique_name("sim2real-xsvc-permsrcacctfn-")
    rule = ctx.unique_name("sim2real-xsvc-permsrcacctrule-")

    stack_id = _deploy(ctx, cfn, stack, _template(fn, rule, pin_account=False))
    status = _stack_status(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"first deploy ended {status!r}, expected CREATE_COMPLETE"
    partition = stack_id.split(":")[1]
    rule_arn = f"arn:{partition}:events:{ctx.region}:{ctx.account}:rule/{rule}"
    before = _statements(lam, fn)
    assert len(before) == 1, f"expected one statement after the first deploy, got {len(before)}"
    old_sid = before[0]["Sid"]
    assert before[0]["Condition"] == {"ArnLike": {"AWS:SourceArn": rule_arn}}, (
        f"first statement's Condition {before[0]['Condition']!r}, expected only the rule ArnLike")

    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-xsvc-pinacct-"),
        TemplateBody=json.dumps(_template(fn, rule, pin_account=True)),
        Capabilities=["CAPABILITY_IAM"], ChangeSetType="UPDATE",
    )["Id"]
    desc = _change_set_status(cfn, cs_id)
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"change set {desc['Status']!r}: {desc.get('StatusReason')!r}")
    planned = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
                c["ResourceChange"].get("Replacement"),
                sorted((d["Target"]["Name"], d["Target"]["RequiresRecreation"])
                       for d in c["ResourceChange"]["Details"]))
               for c in desc["Changes"]]
    want = [("Grant", "Modify", "True", [("SourceAccount", "Always")])]
    assert planned == want, f"planned changes {planned!r}, expected {want!r}"

    cfn.execute_change_set(ChangeSetName=cs_id)
    status = _stack_status(cfn, stack_id, budget_s=600.0)
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}, expected UPDATE_COMPLETE"

    # The replacement is visible at Lambda: one statement, under a new id, carrying the pin.
    after = _statements(lam, fn)
    assert len(after) == 1, f"expected one statement after the replacement, got {len(after)}"
    assert after[0]["Sid"] != old_sid, "the statement id is unchanged; the Permission was not replaced"
    want_cond = {"ArnLike": {"AWS:SourceArn": rule_arn},
                 "StringEquals": {"AWS:SourceAccount": ctx.account}}
    assert after[0]["Condition"] == want_cond, (
        f"replaced statement's Condition {after[0]['Condition']!r}, expected the rule ArnLike plus "
        f"SourceAccount equal to the stack's account")
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Grant")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert after[0]["Sid"] in physical, "the stack's Grant resource does not name the live statement"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
