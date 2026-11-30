"""deploy-lambda-function-read-only-arn-property-passes-change-set-validation."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-function-read-only-arn-property-passes-change-set-validation"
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


def _estate(fn_name: str, arn_property: str | None) -> dict:
    """Role and function exporting GetAtt Arn; ``arn_property`` also sets Arn as a property."""
    props = {"FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
             "Role": {"Fn::GetAtt": ["Runner", "Arn"]}, "Code": {"ZipFile": _HANDLER}}
    if arn_property is not None:
        props["Arn"] = arn_property
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Fn": {"Type": "AWS::Lambda::Function", "Properties": props},
        },
        "Outputs": {"FnArn": {"Value": {"Fn::GetAtt": ["Fn", "Arn"]}}},
    }


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Function template that also sets its read-only Arn passes change-set validation and
    proposes only adds; deployed without it, GetAtt Arn equals the FunctionArn Lambda reports.
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    prefix = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:"

    # Proposed only: this change set is never executed.
    staged_fn = ctx.unique_name("sim2real-xsvc-roarn-s-")
    staged = _open_change_set(ctx, cf, ctx.unique_name("sim2real-xsvc-roarnset-"),
                              _estate(staged_fn, f"{prefix}{staged_fn}"))
    cs = _settled(cf, staged["Id"])
    assert cs["Status"] == "CREATE_COMPLETE", f"Arn-as-property change set ended {cs['Status']!r}"
    rows = _validation_rows(cf, staged["Id"])
    assert rows == [], f"Arn-as-property change set reported validation errors: {rows!r}"
    proposed = sorted((c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"],
                       c["ResourceChange"]["ResourceType"]) for c in cs["Changes"])
    want = [("Add", "Fn", "AWS::Lambda::Function"), ("Add", "Runner", "AWS::IAM::Role")]
    assert proposed == want, f"proposed changes: expected {want!r}, got {proposed!r}"
    made = cf.describe_stack_resources(StackName=staged["StackId"])["StackResources"]
    assert made == [], f"an unexecuted change set provisioned {len(made)} resource(s): {made!r}"
    absent = _refusal(lambda: lam.get_function(FunctionName=staged_fn))
    want_absent = ("ResourceNotFoundException", f"Function not found: {prefix}{staged_fn}")
    assert absent == want_absent, f"unexecuted function lookup: expected {want_absent!r}, got {absent!r}"

    ok_fn = ctx.unique_name("sim2real-xsvc-roarn-g-")
    ok = _open_change_set(ctx, cf, ctx.unique_name("sim2real-xsvc-roarnok-"),
                          _estate(ok_fn, None))
    cs = _settled(cf, ok["Id"])
    assert cs["Status"] == "CREATE_COMPLETE", f"twin without Arn ended {cs['Status']!r}"
    cf.execute_change_set(ChangeSetName=ok["Id"])
    cf.get_waiter("stack_create_complete").wait(
        StackName=ok["StackId"], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    stack = cf.describe_stacks(StackName=ok["StackId"])["Stacks"][0]
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    reported = lam.get_function(FunctionName=ok_fn)["Configuration"]["FunctionArn"]
    assert reported == f"{prefix}{ok_fn}", f"Lambda reports FunctionArn {reported!r}"
    assert outputs == {"FnArn": reported}, f"stack outputs {outputs!r}, Lambda reports {reported!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
