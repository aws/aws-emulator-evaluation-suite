"""deploy-event-invoke-config-function-name-change-moves-the-config."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-event-invoke-config-function-name-change-moves-the-config"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_CODE = "def handler(event, context):\n    return {'seen': event}\n"


def _function(role: str) -> dict:
    return {"Type": "AWS::Lambda::Function", "Properties": {
        "Runtime": "python3.13", "Handler": "index.handler", "Timeout": 10,
        "Role": {"Fn::GetAtt": [role, "Arn"]}, "Code": {"ZipFile": _CODE}, "Tags": _MARK}}


def _template(target: str) -> str:
    """Two functions and one asynchronous-invocation config attached to ``target``."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"}}]}
    return json.dumps({
        "Resources": {
            "RunRole": {"Type": "AWS::IAM::Role",
                        "Properties": {"AssumeRolePolicyDocument": trust, "Tags": _MARK}},
            "First": _function("RunRole"),
            "Second": _function("RunRole"),
            "AsyncSettings": {"Type": "AWS::Lambda::EventInvokeConfig", "Properties": {
                "FunctionName": {"Ref": target}, "Qualifier": "$LATEST",
                "MaximumRetryAttempts": 1, "MaximumEventAgeInSeconds": 420}},
        },
        "Outputs": {
            "First": {"Value": {"Ref": "First"}},
            "Second": {"Value": {"Ref": "Second"}},
        },
    })


def _settled(cf, stack_id: str, budget_s: float = 600.0) -> dict:
    """The stack once no operation is in progress on it."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(2)


def _remove_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    final = _settled(cf, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack deletion finished as {final!r}")


def _no_config(got: tuple, function: str) -> None:
    """Assert the not-found refusal that names the function's $LATEST ARN in its fixed framing."""
    code, message = got
    assert code == "ResourceNotFoundException", f"expected ResourceNotFoundException, got {code!r}"
    framed = (message.startswith("The function arn:aws:lambda:")
              and message.endswith(":$LATEST doesn't have an EventInvokeConfig"))
    assert framed and f":function:{function}:" in message, (
        f"the not-found message does not frame the function's $LATEST ARN: {message!r}")


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _settings(cfg: dict) -> tuple:
    return cfg["MaximumRetryAttempts"], cfg["MaximumEventAgeInSeconds"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """FunctionName of AWS::Lambda::EventInvokeConfig is create-only: pointing it at another
    function plans a replacement, the config then reads on the new function and is gone from the old.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-eventinvokeconfig.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    stack_id = cf.create_stack(StackName=ctx.unique_name("sim2real-xsvc-eicfn-"),
                               TemplateBody=_template("First"),
                               Capabilities=["CAPABILITY_IAM"], Tags=_MARK)["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cf, stack_id))
    created = _settled(cf, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", f"create ended {created['StackStatus']!r}"
    names = {o["OutputKey"]: o["OutputValue"] for o in created["Outputs"]}

    first = lam.get_function_event_invoke_config(FunctionName=names["First"], Qualifier="$LATEST")
    assert _settings(first) == (1, 420), f"the first function's config reads {_settings(first)!r}"
    absent = _refusal(lambda: lam.get_function_event_invoke_config(
        FunctionName=names["Second"], Qualifier="$LATEST"))
    _no_config(absent, names["Second"])
    before_id = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="AsyncSettings")[
        "StackResourceDetail"]["PhysicalResourceId"]

    change = "sim2real-retarget"
    cf.create_change_set(StackName=stack_id, ChangeSetName=change, ChangeSetType="UPDATE",
                         TemplateBody=_template("Second"), Capabilities=["CAPABILITY_IAM"])
    deadline = time.monotonic() + 180
    while True:
        plan = cf.describe_change_set(StackName=stack_id, ChangeSetName=change)
        if plan["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {plan['Status']!r} after 180s")
        time.sleep(2)
    assert plan["Status"] == "CREATE_COMPLETE", f"the change set ended {plan['Status']!r}"
    touched = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in plan["Changes"] if c["Type"] == "Resource"}
    assert list(touched) == ["AsyncSettings"], f"retargeting touches {sorted(touched)!r}"
    config = touched["AsyncSettings"]
    assert (config["Action"], config["Replacement"]) == ("Modify", "True"), (
        f"planned {config['Action']!r} with Replacement {config['Replacement']!r}")
    why = {d["Target"].get("Name"): d["Target"].get("RequiresRecreation")
           for d in config["Details"] if d["Target"]["Attribute"] == "Properties"}
    assert why == {"FunctionName": "Always"}, f"recreation per property: {why!r}"

    cf.execute_change_set(StackName=stack_id, ChangeSetName=change)
    updated = _settled(cf, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", f"update ended {updated['StackStatus']!r}"
    after_id = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="AsyncSettings")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert after_id != before_id, "the replaced config kept its physical id"

    moved = lam.get_function_event_invoke_config(FunctionName=names["Second"], Qualifier="$LATEST")
    assert _settings(moved) == (1, 420), f"the second function's config reads {_settings(moved)!r}"
    left = _refusal(lambda: lam.get_function_event_invoke_config(
        FunctionName=names["First"], Qualifier="$LATEST"))
    _no_config(left, names["First"])
    remaining = lam.list_function_event_invoke_configs(FunctionName=names["First"])
    assert remaining["FunctionEventInvokeConfigs"] == [], (
        f"the first function still lists {len(remaining['FunctionEventInvokeConfigs'])} config(s)")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
