"""cfn-lambda-permission-getatt-id-is-the-policy-statement-sid."""
from __future__ import annotations

import json
import time


from behavioral_harness import tags

CHECK = "cfn-lambda-permission-getatt-id-is-the-policy-statement-sid"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SOURCE = "def handler(event, context):\n    return {'served': True}\n"


def _await_stack(cf, stack_id: str, budget_s: float = 420.0) -> str:
    """Poll DescribeStacks until the status stops ending in _IN_PROGRESS; return it."""
    end = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(3)


def _teardown_stack(cf, stack_id: str) -> None:
    """DeleteStack by id, then require DELETE_COMPLETE; anything else raises."""
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS"):
        _await_stack(cf, stack_id)
    cf.delete_stack(StackName=stack_id)
    final = _await_stack(cf, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"DeleteStack finished as {final!r}")


def _template(function_name: str) -> str:
    """Exec role, function, and a Permission letting this account invoke it."""
    perm = {"FunctionName": {"Ref": "Fn"}, "Action": "lambda:InvokeFunction",
            "Principal": {"Ref": "AWS::AccountId"}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Role": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function_name, "Runtime": "python3.13",
                "Handler": "index.handler", "Role": {"Fn::GetAtt": ["Role", "Arn"]},
                "Code": {"ZipFile": _SOURCE}}},
            "Perm": {"Type": "AWS::Lambda::Permission", "Properties": perm},
        },
        "Outputs": {
            "PermId": {"Value": {"Fn::GetAtt": ["Perm", "Id"]}},
            "PermRef": {"Value": {"Ref": "Perm"}},
        },
    })


def _start(ctx, cf, name: str, body: str) -> str:
    """CreateStack tagged sim2real=<name>; its delete is registered at once."""
    stack_id = cf.create_stack(StackName=name, TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
                               Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
    ctx.on_cleanup(lambda s=stack_id: _teardown_stack(cf, s))
    return stack_id


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Fn::GetAtt Id of an AWS::Lambda::Permission is the Sid of the statement it adds to the
    function's resource policy, and that statement grants exactly the templated principal and action.
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    fn = ctx.unique_name("sim2real-cfpid-")
    stack_id = _start(ctx, cf, ctx.unique_name("sim2real-cfpid-stack-"), _template(fn))

    status = _await_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"permission stack ended in {status!r}"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    assert outs.get("PermId") and outs.get("PermId") == outs.get("PermRef"), (
        f"Fn::GetAtt Id is empty or differs from Ref: present={bool(outs.get('PermId'))}, "
        f"equal={outs.get('PermId') == outs.get('PermRef')}")

    partition = stack_id.split(":")[1]
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    statements = json.loads(lam.get_policy(FunctionName=fn)["Policy"])["Statement"]
    assert [s.get("Sid") == outs["PermId"] for s in statements] == [True], (
        f"each resource-policy statement's Sid equal to Fn::GetAtt Id: "
        f"{[s.get('Sid') == outs['PermId'] for s in statements]!r}, expected [True]")
    grant = statements[0]
    got = (grant.get("Effect"), grant.get("Action"),
           grant.get("Principal") == {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
           grant.get("Resource") == fn_arn)
    assert got == ("Allow", "lambda:InvokeFunction", True, True), (
        f"statement (Effect, Action, principal is this account's root, resource is the function): "
        f"{got!r}, expected ('Allow', 'lambda:InvokeFunction', True, True)")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
