"""deploy-lambda-permission-function-name-with-dot-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-permission-function-name-with-dot-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_HANDLER = "def handler(event, context):\n    return {'pong': event.get('ping')}\n"

_FN_LEN = 64  # the longest function name Lambda accepts
_PERM_MAX = 140  # AWS::Lambda::Permission FunctionName maxLength


def _stack_gone(cf, name: str, holder: dict) -> None:
    """Delete the stack this check opened (by id once known) and wait until it is gone."""
    ref = holder.get("id", name)
    try:
        status = cf.describe_stacks(StackName=ref)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"].get("Message") == f"Stack with id {ref} does not exist":
            return
        raise
    if status == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=ref)
    cf.get_waiter("stack_delete_complete").wait(
        StackName=ref, WaiterConfig={"Delay": 2, "MaxAttempts": 225})


def _open_change_set(ctx, cf, stack: str, body: dict) -> dict:
    """A CREATE change set for a new stack, its deletion registered before the call."""
    holder: dict = {}
    ctx.on_cleanup(lambda: _stack_gone(cf, stack, holder))
    resp = cf.create_change_set(
        StackName=stack, ChangeSetName="sim2real-proposal", ChangeSetType="CREATE",
        TemplateBody=json.dumps(body), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": stack}])
    holder["id"] = resp["StackId"]
    return resp


def _settled(cf, change_set_id: str, budget_s: float = 240.0) -> dict:
    """DescribeChangeSet once its Status is CREATE_COMPLETE or FAILED."""
    deadline = time.monotonic() + budget_s
    while True:
        cs = cf.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _validation_rows(cf, change_set_id: str) -> list:
    """Sorted (logical id, name, status, failure mode, path) of each VALIDATION_ERROR event."""
    rows, token = [], None
    while True:
        kw = {"ChangeSetName": change_set_id}
        if token:
            kw["NextToken"] = token
        page = cf.describe_events(**kw)
        rows += [(e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
                  e.get("ValidationFailureMode"), e.get("ValidationPath"))
                 for e in page.get("OperationEvents", []) if e.get("EventType") == "VALIDATION_ERROR"]
        token = page.get("NextToken")
        if not token:
            return sorted(rows)


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _estate(ctx, fn_name: str, grant_target: str) -> dict:
    """Role and function, plus a Permission naming ``grant_target`` literally."""
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["Runner", "Arn"]}, "Code": {"ZipFile": _HANDLER}}},
            "Grant": {"Type": "AWS::Lambda::Permission", "DependsOn": "Fn", "Properties": {
                "FunctionName": grant_target, "Action": "lambda:InvokeFunction",
                "Principal": ctx.account}},
        },
    }


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Permission FunctionName with a '.' in the name part fails change-set validation on that
    property and provisions nothing; the twin spelled with '_' deploys and its grant reads back.
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    prefix = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:"

    bad_fn = ctx.unique_name("sim2real-xsvc-pdot-b-") + "_x"
    bad_target = bad_fn[:-2] + ".x"  # one character differs: '.' is outside the name pattern
    bad = _open_change_set(ctx, cf, ctx.unique_name("sim2real-xsvc-pdotbad-"),
                           _estate(ctx, bad_fn, bad_target))
    cs = _settled(cf, bad["Id"])
    assert cs["Status"] == "FAILED", f"dotted FunctionName change set ended {cs['Status']!r}"
    got = _validation_rows(cf, bad["Id"])
    want = [("Grant", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             "/Resources/Grant/Properties/FunctionName")]
    assert got == want, f"validation errors: expected {want!r}, got {got!r}"
    held = cf.describe_stacks(StackName=bad["StackId"])["Stacks"][0]["StackStatus"]
    assert held == "REVIEW_IN_PROGRESS", f"refused stack moved to {held!r}"
    made = cf.describe_stack_resources(StackName=bad["StackId"])["StackResources"]
    assert made == [], f"refused change set provisioned {len(made)} resource(s): {made!r}"
    absent = _refusal(lambda: lam.get_function(FunctionName=bad_fn))
    want_absent = ("ResourceNotFoundException", f"Function not found: {prefix}{bad_fn}")
    assert absent == want_absent, f"refused function lookup: expected {want_absent!r}, got {absent!r}"

    ok_fn = ctx.unique_name("sim2real-xsvc-pdot-g-") + "_x"
    ok = _open_change_set(ctx, cf, ctx.unique_name("sim2real-xsvc-pdotok-"),
                          _estate(ctx, ok_fn, ok_fn))
    cs = _settled(cf, ok["Id"])
    assert cs["Status"] == "CREATE_COMPLETE", f"underscore twin change set ended {cs['Status']!r}"
    assert _validation_rows(cf, ok["Id"]) == [], "the underscore twin reported validation errors"
    cf.execute_change_set(ChangeSetName=ok["Id"])
    cf.get_waiter("stack_create_complete").wait(
        StackName=ok["StackId"], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    policy = json.loads(lam.get_policy(FunctionName=ok_fn)["Policy"])
    grants = [(s.get("Effect"), s.get("Principal"), s.get("Action"), s.get("Resource"))
              for s in policy["Statement"]]
    want_grant = [("Allow", {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                   "lambda:InvokeFunction", f"{prefix}{ok_fn}")]
    assert grants == want_grant, f"function policy: expected {want_grant!r}, got {grants!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
