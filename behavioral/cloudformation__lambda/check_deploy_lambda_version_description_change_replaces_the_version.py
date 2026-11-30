"""deploy-lambda-version-description-change-replaces-the-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-version-description-change-replaces-the-version"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda", "logs"]

_STACK_WAIT_S = 360.0
_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = (
    "BUILD = {build!r}\n"
    "def handler(event, context):\n"
    "    return {{'build': BUILD, 'version': context.function_version}}\n"
)
_FIRST_NOTE = "release candidate one"
_SECOND_NOTE = "release candidate two"


def _body(fn_name: str, note: str, build: str) -> str:
    """A function whose code reports ``build`` and one published Version described as ``note``."""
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
                    "ManagedPolicyArns": [{"Fn::Sub": (
                        "arn:${AWS::Partition}:iam::aws:policy/service-role/"
                        "AWSLambdaBasicExecutionRole"
                    )}],
                    "Tags": _LABEL,
                },
            },
            "Subject": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE.format(build=build)},
                    "Tags": _LABEL,
                },
            },
            "Release": {
                "Type": "AWS::Lambda::Version",
                "Properties": {"FunctionName": {"Ref": "Subject"}, "Description": note},
            },
        },
    })


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Description is create-only on AWS::Lambda::Version: a change set plans its edit, made with
    new code, as a replacement that publishes a later invocable version and deletes the old one.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-version.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-xsvc-verdesc-")
    stack_name = ctx.unique_name("sim2real-xsvc-verdesc-stk-")

    ctx.on_cleanup(lambda: _purge_group(logs, f"/aws/lambda/{fn_name}"))
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body(fn_name, _FIRST_NOTE, "one"),
        Capabilities=["CAPABILITY_IAM"], Tags=_LABEL,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(ctx, cfn, sid))
    _must_end(cfn, _await(ctx, cfn, stack_id), "CREATE_COMPLETE")

    first_arn = _physical(cfn, stack_id, "Release")
    first = first_arn.rsplit(":", 1)[-1]
    assert first_arn == f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}:{first}", (
        f"Release's physical id has shape {first_arn.split(':')[:3]!r}, expected a version ARN"
    )
    got = lam.get_function_configuration(FunctionName=fn_name, Qualifier=first)["Description"]
    assert got == _FIRST_NOTE, f"version {first} describes itself as {got!r}"
    _invoke_version(lam, fn_name, first, "one")

    # the change set plans a replacement for the Description edit
    plan = ctx.unique_name("sim2real-verdesc-plan-")
    cfn.create_change_set(
        StackName=stack_id, ChangeSetName=plan, ChangeSetType="UPDATE",
        TemplateBody=_body(fn_name, _SECOND_NOTE, "two"), Capabilities=["CAPABILITY_IAM"],
    )
    cfn.get_waiter("change_set_create_complete").wait(
        StackName=stack_id, ChangeSetName=plan, WaiterConfig={"Delay": 2, "MaxAttempts": 90},
    )
    changes = [
        c["ResourceChange"]
        for c in cfn.describe_change_set(StackName=stack_id, ChangeSetName=plan)["Changes"]
    ]
    planned = sorted((c["LogicalResourceId"], c["Action"], c.get("Replacement")) for c in changes)
    assert planned == [("Release", "Modify", "True"), ("Subject", "Modify", "False")], (
        f"the planned changes were {planned!r}"
    )
    release = next(c for c in changes if c["LogicalResourceId"] == "Release")
    why = [
        (d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
        for d in release["Details"]
        if d["Target"]["Attribute"] == "Properties" and d.get("ChangeSource") == "DirectModification"
    ]
    assert why == [("Description", "Always")], f"the replacement was attributed to {why!r}"

    cfn.execute_change_set(StackName=stack_id, ChangeSetName=plan)
    _must_end(cfn, _await(ctx, cfn, stack_id), "UPDATE_COMPLETE")

    # the stack now points at a different, invocable version that carries the new Description
    second_arn = _physical(cfn, stack_id, "Release")
    second = second_arn.rsplit(":", 1)[-1]
    assert second != first and second.isdigit() and int(second) > int(first), (
        f"replacement should publish a later version than {first!r}, Release now points at {second!r}"
    )
    got = lam.get_function_configuration(FunctionName=fn_name, Qualifier=second)["Description"]
    assert got == _SECOND_NOTE, f"version {second} describes itself as {got!r}"
    _invoke_version(lam, fn_name, second, "two")

    # the replaced version was deleted by the update's cleanup phase
    want = (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}:{first}",
    )
    gone = _refusal(lambda: lam.get_function_configuration(FunctionName=fn_name, Qualifier=first))
    assert gone == want, f"the replaced version answered {gone!r}, expected {want!r}"
    listed = sorted(
        v["Version"]
        for page in lam.get_paginator("list_versions_by_function").paginate(FunctionName=fn_name)
        for v in page["Versions"]
    )
    assert listed == sorted(["$LATEST", second]), f"versions listed after the update: {listed!r}"


def _invoke_version(lam, fn_name: str, version: str, build: str) -> None:
    out = lam.invoke(FunctionName=fn_name, Qualifier=version, Payload=b"{}")
    body = json.loads(out["Payload"].read())
    assert "FunctionError" not in out and body == {"build": build, "version": version}, (
        f"invoking version {version} returned {out.get('FunctionError')!r} with {body!r}"
    )


def _physical(cfn, stack_id: str, logical: str) -> str:
    return cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)[
        "StackResourceDetail"]["PhysicalResourceId"]


def _refusal(call) -> tuple:
    """``(code, message)`` of the error ``call`` raises; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _await(ctx, cfn, stack_id: str) -> dict:
    """Poll the stack until it leaves every *_IN_PROGRESS status."""
    left = ctx.time_left()
    budget = _STACK_WAIT_S if left is None else max(5.0, min(_STACK_WAIT_S, left - 10.0))
    deadline = time.monotonic() + budget
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget:.0f}s")
        time.sleep(3)


def _must_end(cfn, stack: dict, want: str) -> None:
    if stack["StackStatus"] == want:
        return
    bad = [
        (e["LogicalResourceId"], e["ResourceStatus"])
        for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack["StackId"])
        for e in page["StackEvents"] if e["ResourceStatus"].endswith("_FAILED")
    ]
    raise AssertionError(f"stack ended {stack['StackStatus']!r}, expected {want!r}; failed: {bad!r}")


def _remove_stack(ctx, cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; raises on any other end state."""
    try:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if stack["StackStatus"] == "DELETE_COMPLETE":
        return
    if stack["StackStatus"].endswith("_IN_PROGRESS"):
        _await(ctx, cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    _must_end(cfn, _await(ctx, cfn, stack_id), "DELETE_COMPLETE")


def _purge_group(logs, name: str, *, clean_reads: int = 3, pause_s: float = 5.0,
                 budget_s: float = 150.0) -> None:
    """Delete ``name`` until it reads absent ``clean_reads`` times running; raises past the budget."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < clean_reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < clean_reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(pause_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
