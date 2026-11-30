"""deploy-permission-principal-change-replaces-the-statement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-permission-principal-change-replaces-the-statement"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_HANDLER = "def handler(event, context):\n    return {'ok': True}\n"
_DONE = {"CREATE_COMPLETE", "UPDATE_COMPLETE", "ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
         "CREATE_FAILED", "ROLLBACK_FAILED", "UPDATE_ROLLBACK_FAILED", "DELETE_FAILED"}


def _body(fn_name: str, account: str, principal: str) -> str:
    """A function with an owned role and one service-principal grant scoped to this account."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Role": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Func": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["Role", "Arn"]}, "Code": {"ZipFile": _HANDLER}}},
            "Grant": {"Type": "AWS::Lambda::Permission", "Properties": {
                "FunctionName": {"Ref": "Func"}, "Action": "lambda:InvokeFunction",
                "Principal": principal, "SourceAccount": account}},
        },
        "Outputs": {"FuncArn": {"Value": {"Fn::GetAtt": ["Func", "Arn"]}}},
    })


def _settle(cfn, stack_id: str, budget_s: float = 420.0) -> str:
    """Poll the stack until it reaches a status no further work will change."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(5)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; anything else raises."""
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + 420
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete ended in {status!r}")
        time.sleep(5)


def _physical_id(cfn, stack_id: str, logical: str) -> str:
    res = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)
    return res["StackResourceDetail"]["PhysicalResourceId"]


def _statements(lam, fn_name: str) -> dict:
    """The function's resource-policy statements keyed by Sid."""
    return {s["Sid"]: s for s in json.loads(lam.get_policy(FunctionName=fn_name)["Policy"])["Statement"]}


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, it returned {result!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing Principal on an AWS::Lambda::Permission is a replacement: the change set says so,
    and after it runs the function's policy holds a new statement for the new principal only.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-xsvc-prin-")
    stack = ctx.unique_name("sim2real-xsvc-prinstk-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_body(fn_name, ctx.account, "s3.amazonaws.com"),
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"create ended in {status!r}, expected CREATE_COMPLETE"
    partition = stack_id.split(":")[1]
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"

    first_id = _physical_id(cfn, stack_id, "Grant")
    before = _statements(lam, fn_name)
    assert len(before) == 1, f"expected one statement after create, policy holds {len(before)}"
    (first_sid, first_stmt), = before.items()
    assert first_stmt["Principal"] == {"Service": "s3.amazonaws.com"}, (
        f"created statement Principal is {first_stmt['Principal']!r}, expected the s3 service")

    change = cfn.create_change_set(
        StackName=stack_id, ChangeSetName="principal-swap", ChangeSetType="UPDATE",
        TemplateBody=_body(fn_name, ctx.account, "sns.amazonaws.com"), Capabilities=["CAPABILITY_IAM"],
    )["Id"]
    cfn.get_waiter("change_set_create_complete").wait(
        ChangeSetName=change, StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    changes = cfn.describe_change_set(ChangeSetName=change, StackName=stack_id)["Changes"]
    by_logical = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"] for c in changes}
    assert sorted(by_logical) == ["Grant"], f"change set touches {sorted(by_logical)!r}, expected only Grant"
    grant = by_logical["Grant"]
    assert (grant["Action"], grant["Replacement"]) == ("Modify", "True"), (
        f"Grant change is Action={grant['Action']!r} Replacement={grant['Replacement']!r}, "
        f"expected Modify with Replacement True")
    recreation = {(d["Target"].get("Name"), d["Target"].get("RequiresRecreation")) for d in grant["Details"]
                  if d["Target"].get("Attribute") == "Properties"}
    assert ("Principal", "Always") in recreation, (
        f"Grant property details are {sorted(recreation)!r}, expected Principal with RequiresRecreation Always")

    cfn.execute_change_set(ChangeSetName=change, StackName=stack_id)
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"update ended in {status!r}, expected UPDATE_COMPLETE"

    second_id = _physical_id(cfn, stack_id, "Grant")
    assert second_id != first_id, "the Grant physical id is unchanged after a replacing update"
    after = _statements(lam, fn_name)
    assert first_sid not in after, "the replaced statement is still in the function's policy"
    assert len(after) == 1, f"expected exactly one statement after the update, policy holds {len(after)}"
    (_, stmt), = after.items()
    want = {
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"}, "Action": "lambda:InvokeFunction",
        "Resource": fn_arn, "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account}},
    }
    got = {k: stmt.get(k) for k in want}
    assert got == want, f"replacement statement is {got!r}, expected {want!r}"

    _remove_stack(cfn, stack_id)
    gone = _refusal(lambda: lam.get_function(FunctionName=fn_name))
    assert gone == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"GetFunction after the stack delete gave {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
