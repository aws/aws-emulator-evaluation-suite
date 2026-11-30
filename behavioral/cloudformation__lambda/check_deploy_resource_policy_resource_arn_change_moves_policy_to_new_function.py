"""deploy-resource-policy-resource-arn-change-moves-policy-to-new-function."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-resource-policy-resource-arn-change-moves-policy-to-new-function"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_CODE = "def handler(event, context):\n    return event\n"
_SID = "BucketEventsInvoke"


def _function(name: str) -> dict:
    return {"Type": "AWS::Lambda::Function", "Properties": {
        "FunctionName": name, "Runtime": "python3.13", "Handler": "index.handler",
        "Role": {"Fn::GetAtt": ["Runner", "Arn"]}, "Code": {"ZipFile": _CODE}}}


def _stack_body(first: str, second: str, account: str, target: str) -> str:
    """Two functions sharing one owned role, and a resource policy attached to ``target``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "First": _function(first),
            "Second": _function(second),
            "Policy": {"Type": "AWS::Lambda::ResourcePolicy", "Properties": {
                "ResourceArn": {"Fn::GetAtt": [target, "Arn"]},
                "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Sid": _SID, "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                    "Action": "lambda:InvokeFunction", "Resource": {"Fn::GetAtt": [target, "Arn"]},
                    "Condition": {"StringEquals": {"AWS:SourceAccount": account}}}]}}},
        },
    })


def _until_settled(cfn, stack_id: str, budget_s: float = 480.0) -> str:
    """Poll the stack status until no operation is in progress."""
    stop = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if "IN_PROGRESS" not in status:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack remained {status!r} for {budget_s:.0f}s")
        time.sleep(5)


def _tear_down(cfn, stack_id: str) -> None:
    """Delete the stack and raise unless it reaches DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    final = _until_settled(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete reached {final!r}")


def _refused(fn) -> tuple:
    """``(code, message)`` of the error raised by ``fn``; returning normally raises."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {value!r}")


def _sids(lam, name: str) -> list:
    return sorted(s["Sid"] for s in json.loads(lam.get_policy(FunctionName=name)["Policy"])["Statement"])


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Pointing an AWS::Lambda::ResourcePolicy at another function is a replacement: the change set
    says so, the new function gains the statement and the old one is left with no policy at all.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    first = ctx.unique_name("sim2real-xsvc-rpa-")
    second = ctx.unique_name("sim2real-xsvc-rpb-")
    stack = ctx.unique_name("sim2real-xsvc-rpstk-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_stack_body(first, second, ctx.account, "First"),
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _tear_down(cfn, sid))
    status = _until_settled(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create reached {status!r}, expected CREATE_COMPLETE"
    partition = stack_id.split(":")[1]
    second_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{second}"

    assert _sids(lam, first) == [_SID], f"the first function's policy Sids are {_sids(lam, first)!r}"
    no_policy = _refused(lambda: lam.get_policy(FunctionName=second))
    assert no_policy == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"GetPolicy on the function with no policy returned {no_policy!r}")

    change = cfn.create_change_set(
        StackName=stack_id, ChangeSetName="retarget-policy", ChangeSetType="UPDATE",
        TemplateBody=_stack_body(first, second, ctx.account, "Second"), Capabilities=["CAPABILITY_IAM"],
    )["Id"]
    cfn.get_waiter("change_set_create_complete").wait(
        ChangeSetName=change, StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    rc = [c["ResourceChange"] for c in cfn.describe_change_set(ChangeSetName=change, StackName=stack_id)["Changes"]]
    listed = [(r["LogicalResourceId"], r["Action"], r.get("Replacement")) for r in rc]
    assert listed == [("Policy", "Modify", "True")], (
        f"change set lists {listed!r}, expected only Policy as a Modify with Replacement True")
    arn_rows = {d["Target"].get("RequiresRecreation") for d in rc[0]["Details"]
                if d["Target"].get("Name") == "ResourceArn"}
    assert arn_rows == {"Always"}, f"ResourceArn detail RequiresRecreation values are {arn_rows!r}, expected Always"

    cfn.execute_change_set(ChangeSetName=change, StackName=stack_id)
    status = _until_settled(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"stack update reached {status!r}, expected UPDATE_COMPLETE"

    statements = json.loads(lam.get_policy(FunctionName=second)["Policy"])["Statement"]
    assert [s["Sid"] for s in statements] == [_SID], (
        f"the second function's policy Sids are {[s['Sid'] for s in statements]!r}, expected [{_SID!r}]")
    want = {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "lambda:InvokeFunction", "Resource": second_arn,
            "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account}}}
    got = {k: statements[0].get(k) for k in want}
    assert got == want, f"moved statement is {got!r}, expected {want!r}"
    left_behind = _refused(lambda: lam.get_policy(FunctionName=first))
    assert left_behind == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"GetPolicy on the first function after the move returned {left_behind!r}")
    phys = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Policy")
    assert phys["StackResourceDetail"]["PhysicalResourceId"] == second_arn, (
        "the policy's physical id does not name the second function's ARN")

    _tear_down(cfn, stack_id)
    after = _refused(lambda: lam.get_function(FunctionName=second))
    assert after == ("ResourceNotFoundException", f"Function not found: {second_arn}"), (
        f"GetFunction after the stack delete returned {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
