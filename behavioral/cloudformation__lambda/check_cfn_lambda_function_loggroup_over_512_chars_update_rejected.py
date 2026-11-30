"""cfn-lambda-function-loggroup-over-512-chars-update-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-function-loggroup-over-512-chars-update-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_BOUND_S = 600.0  # one stack operation over a role and a function
_PY = "def handler(event, context):\n    return 'logs'\n"


def _named(prefix: str, size: int) -> str:
    """``prefix`` padded with 'x' to exactly ``size`` characters."""
    value = prefix + "x" * (size - len(prefix))
    assert len(value) == size, f"padding produced {len(value)} characters, wanted {size}"
    return value


def _stack_body(function_name: str, log_group: str) -> str:
    """Execution role and a zip function whose LoggingConfig names ``log_group``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "FnRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function_name, "Runtime": "python3.13",
                "Handler": "index.handler", "Role": {"Fn::GetAtt": ["FnRole", "Arn"]},
                "Code": {"ZipFile": _PY},
                "LoggingConfig": {"LogGroup": log_group, "LogFormat": "Text"}}},
        },
    })


def _until_done(cfn, stack_id: str) -> str:
    """The stack status once nothing is in progress; a stuck stack raises at the bound."""
    end = time.monotonic() + _BOUND_S
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    while status.endswith("_IN_PROGRESS"):
        if time.monotonic() > end:
            raise AssertionError(f"stack remained {status!r} past {_BOUND_S:.0f}s")
        time.sleep(3)
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    return status


def _drop(cfn, stack_id: str) -> None:
    """Delete the stack by id and require DELETE_COMPLETE; idempotent."""
    if _until_done(cfn, stack_id) != "DELETE_COMPLETE":
        cfn.delete_stack(StackName=stack_id)
        final = _until_done(cfn, stack_id)
        if final != "DELETE_COMPLETE":
            raise AssertionError(f"stack delete settled as {final!r}")


def _validations(cfn, stack_id: str) -> list[tuple]:
    """Each VALIDATION_ERROR operation event as (resource, name, status, mode, path), sorted."""
    acc, more = [], {}
    while True:
        page = cfn.describe_events(StackName=stack_id, **more)
        acc.extend((e.get("LogicalResourceId"), e.get("ValidationName"),
                    e.get("ValidationStatus"), e.get("ValidationFailureMode"),
                    e.get("ValidationPath"))
                   for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR")
        if not page.get("NextToken"):
            return sorted(acc)
        more = {"NextToken": page["NextToken"]}


def _not_found(call) -> tuple:
    """(code, message) ``call`` fails with; it succeeding fails the check."""
    try:
        value = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected an error, got {value!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A function's LoggingConfig.LogGroup of exactly 512 characters deploys and reads back; a stack
    update to 513 characters fails property validation and the function keeps its log group.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    stack = ctx.unique_name("sim2real-xsvc-lglen-")
    function_name = ctx.unique_name("sim2real-xsvc-lglen-fn-")
    at_max = _named(f"/sim2real/{function_name}/", 512)
    over_max = _named(f"/sim2real/{function_name}/", 513)

    stack_id = cfn.create_stack(StackName=stack, TemplateBody=_stack_body(function_name, at_max),
                                Capabilities=["CAPABILITY_IAM"],
                                Tags=[{"Key": "sim2real", "Value": stack}])["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop(cfn, sid))
    status = _until_done(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack with a 512-character LogGroup ended {status!r}"

    cfg = lam.get_function_configuration(FunctionName=function_name)["LoggingConfig"]
    assert cfg.get("LogGroup") == at_max, (
        f"LogGroup after create is {len(cfg.get('LogGroup') or '')} characters, "
        f"expected the 512-character name")

    cfn.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                     TemplateBody=_stack_body(function_name, over_max))
    status = _until_done(cfn, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"update to 513 characters ended {status!r}"
    seen = _validations(cfn, stack_id)
    want = [("Fn", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             "/Resources/Fn/Properties/LoggingConfig/LogGroup")]
    assert seen == want, f"validation errors: expected {want!r}, got {seen!r}"

    kept = lam.get_function_configuration(FunctionName=function_name)["LoggingConfig"]
    assert kept.get("LogGroup") == at_max, (
        f"LogGroup after the refused update is {len(kept.get('LogGroup') or '')} characters, "
        f"expected the unchanged 512-character name")

    _drop(cfn, stack_id)
    partition = stack_id.split(":")[1]
    gone = _not_found(lambda: lam.get_function_configuration(FunctionName=function_name))
    expect = ("ResourceNotFoundException", f"Function not found: arn:{partition}:lambda:"
              f"{ctx.region}:{ctx.account}:function:{function_name}")
    assert gone == expect, f"function read after stack delete: expected {expect!r}, got {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
