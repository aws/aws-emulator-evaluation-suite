"""deploy-permission-url-auth-type-change-replaces-the-grant."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-permission-url-auth-type-change-replaces-the-grant"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SOURCE = "def handler(event, context):\n    return 'url'\n"
_STILL_WORKING = ("IN_PROGRESS",)


def _template(function_name: str, account: str, auth_type: str | None) -> str:
    """A function with its own role and an account-scoped function URL grant."""
    grant = {"FunctionName": {"Ref": "Fn"}, "Action": "lambda:InvokeFunctionUrl", "Principal": account}
    if auth_type is not None:
        grant["FunctionUrlAuthType"] = auth_type
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Action": "sts:AssumeRole",
                    "Principal": {"Service": "lambda.amazonaws.com"}}]}}},
            "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function_name, "Handler": "index.handler", "Runtime": "python3.13",
                "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]}, "Code": {"ZipFile": _SOURCE}}},
            "UrlGrant": {"Type": "AWS::Lambda::Permission", "Properties": grant},
        },
    })


def _wait_terminal(cfn, stack_id: str, limit_s: float = 420.0) -> str:
    """The stack's status once nothing is in progress any more."""
    end = time.monotonic() + limit_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith(_STILL_WORKING):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack is still {status!r} after {limit_s:.0f}s")
        time.sleep(5)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack; a delete that does not complete raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _wait_terminal(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished as {status!r}")


def _policy(lam, function_name: str) -> list:
    return json.loads(lam.get_policy(FunctionName=function_name)["Policy"])["Statement"]


def _error(fn) -> tuple:
    """``(code, message)`` from the refusal of ``fn``; it succeeding raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {out!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Setting FunctionUrlAuthType on an existing AWS::Lambda::Permission replaces it: the change set
    marks it recreated, and the policy swaps the unconditioned grant for one scoped to AWS_IAM URLs.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    function_name = ctx.unique_name("sim2real-xsvc-urlauth-")
    stack = ctx.unique_name("sim2real-xsvc-urlauthstk-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template(function_name, ctx.account, None),
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    status = _wait_terminal(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create finished as {status!r}, expected CREATE_COMPLETE"
    partition = stack_id.split(":")[1]
    function_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{function_name}"
    account_root = f"arn:{partition}:iam::{ctx.account}:root"

    initial = _policy(lam, function_name)
    assert len(initial) == 1, f"policy holds {len(initial)} statements after create, expected 1"
    old_sid = initial[0]["Sid"]
    assert "Condition" not in initial[0], (
        f"a grant created without FunctionUrlAuthType carries Condition {initial[0].get('Condition')!r}")
    assert (initial[0]["Action"], initial[0]["Principal"]) == ("lambda:InvokeFunctionUrl", {"AWS": account_root}), (
        f"created grant has Action {initial[0]['Action']!r} and Principal shape "
        f"{sorted(initial[0]['Principal'])!r}, expected lambda:InvokeFunctionUrl for the account root")

    cs = cfn.create_change_set(
        StackName=stack_id, ChangeSetName="add-url-auth-type", ChangeSetType="UPDATE",
        TemplateBody=_template(function_name, ctx.account, "AWS_IAM"), Capabilities=["CAPABILITY_IAM"],
    )["Id"]
    cfn.get_waiter("change_set_create_complete").wait(
        ChangeSetName=cs, StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    rows = [c["ResourceChange"] for c in cfn.describe_change_set(ChangeSetName=cs, StackName=stack_id)["Changes"]]
    summary = [(r["LogicalResourceId"], r["Action"], r.get("Replacement")) for r in rows]
    assert summary == [("UrlGrant", "Modify", "True")], (
        f"change set rows are {summary!r}, expected UrlGrant Modify with Replacement True")
    targets = [d["Target"] for d in rows[0]["Details"] if d["Target"].get("Name") == "FunctionUrlAuthType"]
    assert [t.get("RequiresRecreation") for t in targets] == ["Always"], (
        f"FunctionUrlAuthType detail rows {targets!r}, expected one with RequiresRecreation Always")

    cfn.execute_change_set(ChangeSetName=cs, StackName=stack_id)
    status = _wait_terminal(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"stack update finished as {status!r}, expected UPDATE_COMPLETE"

    current = _policy(lam, function_name)
    sids = [s["Sid"] for s in current]
    assert old_sid not in sids, "the statement the update replaced is still present"
    assert len(current) == 1, f"policy holds {len(current)} statements after the update, expected 1"
    fresh = current[0]
    want = {
        "Effect": "Allow", "Action": "lambda:InvokeFunctionUrl", "Resource": function_arn,
        "Principal": {"AWS": account_root},
        "Condition": {"StringEquals": {"lambda:FunctionUrlAuthType": "AWS_IAM"}},
    }
    got = {k: fresh.get(k) for k in want}
    assert got == want, f"replacement grant is {got!r}, expected {want!r}"

    _drop_stack(cfn, stack_id)
    refusal = _error(lambda: lam.get_policy(FunctionName=function_name))
    assert refusal == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"GetPolicy after the stack delete returned {refusal!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
