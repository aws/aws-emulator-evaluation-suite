"""cfn-lambda-url-target-function-arn-off-pattern-update-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-url-target-function-arn-off-pattern-update-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_WAIT_S = 600.0  # one stack transition on a role, a function and a URL
_CODE = "def handler(event, context):\n    return 'target'\n"
# Spaces and '!' fall outside every alternative of the TargetFunctionArn pattern.
_OFF_PATTERN = "no such function!"


def _template(function_name: str, target) -> str:
    """Role, zip function and an AWS_IAM function URL pointed at ``target``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function_name, "Runtime": "python3.13",
                "Handler": "index.handler", "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                "Code": {"ZipFile": _CODE}}},
            "Url": {"Type": "AWS::Lambda::Url", "Properties": {
                "TargetFunctionArn": target, "AuthType": "AWS_IAM"}},
        },
    })


def _stack_status(cfn, stack_id: str) -> str:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _wait_idle(cfn, stack_id: str) -> str:
    """Poll until no operation is in progress on the stack and return that status."""
    limit = time.monotonic() + _WAIT_S
    while (status := _stack_status(cfn, stack_id)).endswith("_IN_PROGRESS"):
        if time.monotonic() > limit:
            raise AssertionError(f"stack stuck in {status!r} for {_WAIT_S:.0f}s")
        time.sleep(3)
    return status


def _delete(cfn, stack_id: str) -> None:
    """Delete by stack id and require DELETE_COMPLETE; a second call is a no-op."""
    if _wait_idle(cfn, stack_id) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    end = _wait_idle(cfn, stack_id)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"delete of the stack finished as {end!r}")


def _all_events(cfn, stack_id: str) -> list[dict]:
    """Stack events oldest first."""
    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    return [e for page in pages for e in page["StackEvents"]][::-1]


def _failed_validations(cfn, stack_id: str) -> list[tuple]:
    """Sorted (resource, check name, status, mode, path) of each validation-error operation event."""
    out, args = [], {"StackName": stack_id}
    while True:
        page = cfn.describe_events(**args)
        for e in page["OperationEvents"]:
            if e.get("EventType") == "VALIDATION_ERROR":
                out.append((e.get("LogicalResourceId"), e.get("ValidationName"),
                            e.get("ValidationStatus"), e.get("ValidationFailureMode"),
                            e.get("ValidationPath")))
        if "NextToken" not in page:
            return sorted(out)
        args["NextToken"] = page["NextToken"]


def _error_of(call) -> tuple:
    """(Error.Code, Error.Message) of ``call``; it returning normally is an assertion failure."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"call was expected to fail but returned {out!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A function URL may target a bare function name; a stack update to a target containing spaces
    fails property validation on TargetFunctionArn and the function keeps its original URL.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    stack = ctx.unique_name("sim2real-xsvc-urltarget-")
    function_name = ctx.unique_name("sim2real-xsvc-urltarget-fn-")

    stack_id = cfn.create_stack(StackName=stack, Capabilities=["CAPABILITY_IAM"],
                                TemplateBody=_template(function_name, {"Ref": "Fn"}),
                                Tags=[{"Key": "sim2real", "Value": stack}])["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete(cfn, sid))
    status = _wait_idle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack targeting the function by name ended {status!r}"
    partition = stack_id.split(":")[1]
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{function_name}"

    before = lam.get_function_url_config(FunctionName=function_name)
    assert (before["FunctionArn"], before["AuthType"]) == (fn_arn, "AWS_IAM"), (
        f"URL after create: FunctionArn matches={before['FunctionArn'] == fn_arn}, "
        f"AuthType={before['AuthType']!r}")
    url_address = before["FunctionUrl"]

    # Break only the target: validation refuses it before the URL is replaced.
    count = len(_all_events(cfn, stack_id))
    cfn.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                     TemplateBody=_template(function_name, _OFF_PATTERN))
    status = _wait_idle(cfn, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"update to an off-pattern target ended {status!r}"
    got = _failed_validations(cfn, stack_id)
    want = [("Url", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             "/Resources/Url/Properties/TargetFunctionArn")]
    assert got == want, f"validation errors: expected {want!r}, got {got!r}"
    url_rows = [(e["ResourceStatus"], e.get("ResourceStatusReason"))
                for e in _all_events(cfn, stack_id)[count:] if e["LogicalResourceId"] == "Url"]
    assert url_rows == [], f"Url saw stack events during the refused update: {url_rows!r}"

    after = lam.get_function_url_config(FunctionName=function_name)
    kept = (after["FunctionArn"] == fn_arn, after["FunctionUrl"] == url_address)
    assert kept == (True, True), (
        f"after the refused update (same FunctionArn, same FunctionUrl) was {kept!r}")

    _delete(cfn, stack_id)
    got_gone = _error_of(lambda: lam.get_function_url_config(FunctionName=function_name))
    want_gone = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert got_gone == want_gone, f"after stack delete: expected {want_gone!r}, got {got_gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
