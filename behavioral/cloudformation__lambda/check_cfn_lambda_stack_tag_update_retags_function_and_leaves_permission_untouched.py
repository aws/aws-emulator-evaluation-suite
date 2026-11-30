"""cfn-lambda-stack-tag-update-retags-function-and-leaves-permission-untouched."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-lambda-stack-tag-update-retags-function-and-leaves-permission-untouched"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_PY = "def handler(event, context):\n    return 'ok'\n"


def _rest(cf, stack_id: str, budget_s: float = 420.0) -> str:
    """Poll the stack until its status no longer ends in _IN_PROGRESS."""
    end = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(3)


def _tear(cf, stack_id: str) -> None:
    """Delete by stack id; anything but DELETE_COMPLETE raises."""
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS"):
        _rest(cf, stack_id)
    cf.delete_stack(StackName=stack_id)
    end = _rest(cf, stack_id)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"delete of the stack ended {end!r}")


def _events(cf, stack_id: str) -> list:
    """Every DescribeStackEvents row, oldest first."""
    rows = [e for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
            for e in page["StackEvents"]]
    return rows[::-1]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing only a stack's tags retags its AWS::Lambda::Function in place but leaves its
    AWS::Lambda::Permission, which takes no tags, as the same policy statement.
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    fn = ctx.unique_name("sim2real-cfptag-")
    stack = ctx.unique_name("sim2real-cfptag-stack-")
    body = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Assume": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Target": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["Assume", "Arn"]}, "Code": {"ZipFile": _PY}}},
            "Grant": {"Type": "AWS::Lambda::Permission", "Properties": {
                "FunctionName": {"Ref": "Target"}, "Action": "lambda:InvokeFunction",
                "Principal": {"Ref": "AWS::AccountId"}}},
        },
        "Outputs": {"GrantId": {"Value": {"Fn::GetAtt": ["Grant", "Id"]}}},
    })
    first = [{"Key": "sim2real", "Value": stack}, {"Key": "stage", "Value": "one"}]
    stack_id = cf.create_stack(StackName=stack, TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
                               Tags=first)["StackId"]
    ctx.on_cleanup(lambda s=stack_id: _tear(cf, s))
    status = _rest(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended in {status!r}"
    before_events = len(_events(cf, stack_id))
    grant_before = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Grant")[
        "StackResourceDetail"]["PhysicalResourceId"]
    sid_before = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"][0]["OutputValue"]

    cf.update_stack(StackName=stack_id, UsePreviousTemplate=True, Capabilities=["CAPABILITY_IAM"],
                    Tags=[{"Key": "sim2real", "Value": stack}, {"Key": "stage", "Value": "two"}])
    status = _rest(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"tag-only stack update ended in {status!r}"

    touched = {e["LogicalResourceId"] for e in _events(cf, stack_id)[before_events:]}
    assert "Target" in touched and "Grant" not in touched, (
        f"logical ids with events during the tag-only update: {sorted(touched)!r}; expected the "
        f"function 'Target' among them and the permission 'Grant' absent")

    grant_after = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Grant")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert grant_after == grant_before, "the permission's physical id changed across the tag update"

    fn_arn = lam.get_function(FunctionName=fn)["Configuration"]["FunctionArn"]
    stage = lam.list_tags(Resource=fn_arn)["Tags"].get("stage")
    assert stage == "two", f"function tag 'stage' after the update: {stage!r}, expected 'two'"

    policy = json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    kept = [s.get("Sid") == sid_before for s in policy["Statement"]]
    assert kept == [True], (
        f"resource-policy statements whose Sid is the permission's pre-update Id: {kept!r}, "
        f"expected [True]")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
