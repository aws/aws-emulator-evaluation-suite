"""cfn-lambda-system-tags-on-function-and-version-arn-tag-read-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-system-tags-on-function-and-version-arn-tag-read-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_CODE = "def handler(event, context):\n    return {'version': context.function_version}\n"


def _until_settled(cf, stack_id: str, budget_s: float = 420.0) -> str:
    """Return the first stack status outside the *_IN_PROGRESS family."""
    end = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(3)


def _destroy(cf, stack_id: str) -> None:
    """Delete the stack and raise unless it reaches DELETE_COMPLETE."""
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS"):
        _until_settled(cf, stack_id)
    cf.delete_stack(StackName=stack_id)
    end = _until_settled(cf, stack_id)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack deletion stopped at {end!r}")


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack tags its AWS::Lambda::Function with the aws:cloudformation:* system tags, while the
    AWS::Lambda::Version it creates takes no tags: ListTags on the version ARN is refused.
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    fn = ctx.unique_name("sim2real-cfsys-")
    stack = ctx.unique_name("sim2real-cfsys-stack-")
    body = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Func": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["Runner", "Arn"]}, "Code": {"ZipFile": _CODE}}},
            "Snap": {"Type": "AWS::Lambda::Version", "Properties": {
                "FunctionName": {"Ref": "Func"}}},
        },
        "Outputs": {"SnapArn": {"Value": {"Fn::GetAtt": ["Snap", "FunctionArn"]}}},
    })
    stack_id = cf.create_stack(StackName=stack, TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
                               Tags=[{"Key": "sim2real", "Value": stack}])["StackId"]
    ctx.on_cleanup(lambda s=stack_id: _destroy(cf, s))

    status = _until_settled(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack ended in {status!r}"
    partition = stack_id.split(":")[1]
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}

    assert outputs["SnapArn"] == f"{fn_arn}:1", (
        f"Fn::GetAtt FunctionArn of the version is not the function ARN qualified with ':1' "
        f"(ends with {outputs['SnapArn'].rsplit(':', 1)[-1]!r})")

    # Positive control: the unqualified function ARN reads back the stack's tags.
    held = lam.list_tags(Resource=fn_arn)["Tags"]
    got = (sorted(held), held.get("aws:cloudformation:logical-id"),
           held.get("aws:cloudformation:stack-name") == stack,
           held.get("aws:cloudformation:stack-id") == stack_id, held.get("sim2real") == stack)
    want = (["aws:cloudformation:logical-id", "aws:cloudformation:stack-id",
             "aws:cloudformation:stack-name", "sim2real"], "Func", True, True, True)
    assert got == want, f"function tags (keys, logical-id, name ok, id ok, stack tag ok): {got!r}, expected {want!r}"

    # The version the stack created holds no tags of its own, system tags included.
    refused = _refusal(lambda: lam.list_tags(Resource=outputs["SnapArn"]))
    expected = ("InvalidParameterValueException",
                "Tags on function aliases and versions are not supported. Please specify a function ARN.")
    assert refused == expected, f"ListTags on the version ARN: expected {expected!r}, got {refused!r}"

    # The refusal leaves the function's tags as they were.
    again = lam.list_tags(Resource=fn_arn)["Tags"]
    assert again == held, f"function tags changed after the refused read: keys {sorted(again)!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
