"""deploy-lambda-url-target-function-change-replaces-the-url."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-url-target-function-change-replaces-the-url"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = "def handler(event, context):\n    return {'statusCode': 204}\n"


def _body(left: str, right: str, target: str) -> str:
    """Two functions sharing one role, and a Url pointed at the logical id ``target``."""
    def function(name: str) -> dict:
        return {
            "Type": "AWS::Lambda::Function",
            "Properties": {
                "FunctionName": name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                "Code": {"ZipFile": _SOURCE}, "Tags": _LABEL,
            },
        }

    return json.dumps({
        "Resources": {
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "lambda.amazonaws.com"}}],
                    },
                    "Tags": _LABEL,
                },
            },
            "Left": function(left),
            "Right": function(right),
            "Endpoint": {
                "Type": "AWS::Lambda::Url",
                "Properties": {"TargetFunctionArn": {"Fn::GetAtt": [target, "Arn"]},
                               "AuthType": "AWS_IAM"},
            },
        },
        "Outputs": {"Address": {"Value": {"Fn::GetAtt": ["Endpoint", "FunctionUrl"]}}},
    })


def _quiesce(cf, stack_id: str, *, budget_s: float = 420.0) -> dict:
    """Wait for the stack to leave every *_IN_PROGRESS status and return it."""
    deadline = time.monotonic() + budget_s
    while True:
        current = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not current["StackStatus"].endswith("_IN_PROGRESS"):
            return current
        if time.monotonic() > deadline:
            raise AssertionError(f"stack held {current['StackStatus']!r} beyond {budget_s}s")
        time.sleep(3)


def _tear_down(cf, stack_id: str) -> None:
    """Delete by stack id; a final status other than DELETE_COMPLETE raises."""
    cf.delete_stack(StackName=stack_id)
    final = _quiesce(cf, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished as {final!r}")


def _bring_up(ctx, cf, body: str, *, tries: int = 4) -> tuple[str, dict]:
    """Create the stack; when only the new role's propagation failed a function, start over."""
    for attempt in range(tries):
        stack_id = cf.create_stack(StackName=ctx.unique_name("sim2real-xsvc-urlrep-"),
                                   TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
                                   Tags=_LABEL)["StackId"]
        ctx.on_cleanup(lambda sid=stack_id: _tear_down(cf, sid))
        current = _quiesce(cf, stack_id)
        if current["StackStatus"] == "CREATE_COMPLETE":
            return stack_id, current
        lag = any(ev["ResourceStatus"] == "CREATE_FAILED"
                  and "assumed" in (ev.get("ResourceStatusReason") or "")
                  for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
                  for ev in page["StackEvents"])
        if attempt + 1 == tries or not lag:
            raise AssertionError(f"stack create ended {current['StackStatus']!r}")
        _tear_down(cf, stack_id)
        time.sleep(2 ** attempt * 5)
    raise AssertionError("unreachable")


def _change_set_ready(cf, stack_id: str, name: str, *, budget_s: float = 180.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        cs = cf.describe_change_set(StackName=stack_id, ChangeSetName=name)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {budget_s}s")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {got!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """TargetFunctionArn of AWS::Lambda::Url is create-only: retargeting it is planned and applied
    as a replacement, leaving the old function without a URL and the new one with a fresh URL.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-url.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    left = ctx.unique_name("sim2real-xsvc-urlrep-l-")
    right = ctx.unique_name("sim2real-xsvc-urlrep-r-")
    stack_id, first = _bring_up(ctx, cf, _body(left, right, "Left"))
    old_address = {o["OutputKey"]: o["OutputValue"] for o in first["Outputs"]}["Address"]
    assert lam.get_function_url_config(FunctionName=left)["FunctionUrl"] == old_address, (
        "the Url's GetAtt FunctionUrl is not the URL Lambda reports for its target")
    got = _refusal(lambda: lam.get_function_url_config(FunctionName=right))
    assert got == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"the untargeted function should have no URL; GetFunctionUrlConfig gave {got!r}")

    plan = "sim2real-retarget"
    cf.create_change_set(StackName=stack_id, ChangeSetName=plan, ChangeSetType="UPDATE",
                         TemplateBody=_body(left, right, "Right"), Capabilities=["CAPABILITY_IAM"],
                         Tags=_LABEL)
    cs = _change_set_ready(cf, stack_id, plan)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    planned = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in cs["Changes"] if c["Type"] == "Resource"}
    assert sorted(planned) == ["Endpoint"], f"resources the retarget touches: {sorted(planned)!r}"
    change = planned["Endpoint"]
    assert (change["Action"], change["Replacement"]) == ("Modify", "True"), (
        f"retargeting planned {change['Action']!r} with Replacement {change['Replacement']!r}")
    assert "TargetFunctionArn" in {d["Target"].get("Name") for d in change["Details"]}, (
        f"the plan does not attribute the change to TargetFunctionArn: {change['Details']!r}")

    cf.execute_change_set(StackName=stack_id, ChangeSetName=plan)
    after = _quiesce(cf, stack_id)
    assert after["StackStatus"] == "UPDATE_COMPLETE", f"retarget ended {after['StackStatus']!r}"
    new_address = {o["OutputKey"]: o["OutputValue"] for o in after["Outputs"]}["Address"]

    config = lam.get_function_url_config(FunctionName=right)
    assert config["FunctionUrl"] == new_address, "GetAtt FunctionUrl differs from the new target's URL"
    assert config["AuthType"] == "AWS_IAM", f"new URL AuthType {config['AuthType']!r}"
    assert new_address != old_address, "the replacement URL reuses the old function's address"
    got = _refusal(lambda: lam.get_function_url_config(FunctionName=left))
    assert got == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"the replaced URL should be gone from the old target; GetFunctionUrlConfig gave {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
