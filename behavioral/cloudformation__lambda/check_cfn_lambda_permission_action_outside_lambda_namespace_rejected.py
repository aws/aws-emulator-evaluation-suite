"""cfn-lambda-permission-action-outside-lambda-namespace-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-permission-action-outside-lambda-namespace-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_SETTLED_STACK = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "REVIEW_IN_PROGRESS",
})
_HANDLER = "def handler(event, context):\n    return {'answer': 42}\n"


def _stack_status(cfn, stack_id: str) -> str:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _await_stack(cfn, stack_id: str, accept, budget_s: float = 420.0) -> str:
    """Poll the stack by id every 3 s until its status is in ``accept``; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        status = _stack_status(cfn, stack_id)
        if status in accept:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(3)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; any other end raises."""
    status = _stack_status(cfn, stack_id)
    if status == "DELETE_COMPLETE":
        return
    if status not in _SETTLED_STACK:
        _await_stack(cfn, stack_id, _SETTLED_STACK)
    cfn.delete_stack(StackName=stack_id)
    final = _await_stack(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _propose(ctx, cfn, stack: str, body: str) -> str:
    """CreateChangeSet of type CREATE for a new stack; the stack's delete is registered at once."""
    resp = cfn.create_change_set(
        StackName=stack, ChangeSetName=ctx.unique_name("sim2real-cs-"), ChangeSetType="CREATE",
        TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": stack}],
    )
    ctx.on_cleanup(lambda sid=resp["StackId"]: _remove_stack(cfn, sid))
    return resp["Id"]


def _settle_change_set(cfn, cs_arn: str, budget_s: float = 180.0) -> dict:
    """Poll DescribeChangeSet until CREATE_COMPLETE or FAILED; return the description."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(ChangeSetName=cs_arn)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {desc['Status']!r} after {budget_s:.0f}s")
        time.sleep(3)


def _validation_errors(cfn, cs_arn: str) -> list:
    """``(logical id, path, status, failure mode)`` of each VALIDATION_ERROR event, sorted."""
    rows = []
    for page in cfn.get_paginator("describe_events").paginate(ChangeSetName=cs_arn):
        for ev in page["OperationEvents"]:
            if ev.get("EventType") == "VALIDATION_ERROR":
                rows.append((ev.get("LogicalResourceId"), ev.get("ValidationPath"),
                             ev.get("ValidationStatus"), ev.get("ValidationFailureMode")))
    return sorted(rows)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _template(function_name: str, action: str, account: str) -> str:
    """A role, a zip function and a resource-policy grant of ``action`` to the caller's account."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Tags": [{"Key": "sim2real", "Value": function_name}]}},
            "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": function_name, "Runtime": "python3.13",
                "Handler": "index.handler", "Role": {"Fn::GetAtt": ["Runner", "Arn"]},
                "Code": {"ZipFile": _HANDLER},
                "Tags": [{"Key": "sim2real", "Value": function_name}]}},
            "Grant": {"Type": "AWS::Lambda::Permission", "Properties": {
                "FunctionName": {"Ref": "Fn"}, "Action": action, "Principal": account}},
        },
    })


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::Lambda::Permission whose Action is sqs:SendMessage fails the lambda:<Action> pattern
    at that path and provisions nothing; the twin granting lambda:InvokeFunction deploys and the
    function's resource policy holds exactly that one statement for the caller's account.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    foreign_fn = ctx.unique_name("sim2real-xsvc-permact-bad-")
    lambda_fn = ctx.unique_name("sim2real-xsvc-permact-ok-")

    bad_cs = _propose(ctx, cfn, ctx.unique_name("sim2real-xsvc-permact-bad-"),
                      _template(foreign_fn, "sqs:SendMessage", ctx.account))
    good_cs = _propose(ctx, cfn, ctx.unique_name("sim2real-xsvc-permact-ok-"),
                       _template(lambda_fn, "lambda:InvokeFunction", ctx.account))

    bad = _settle_change_set(cfn, bad_cs)
    assert bad["Status"] == "FAILED", f"sqs:SendMessage change set ended {bad['Status']!r}"
    assert bad["ExecutionStatus"] == "UNAVAILABLE", (
        f"failed change set has ExecutionStatus {bad['ExecutionStatus']!r}, expected UNAVAILABLE"
    )
    errors = _validation_errors(cfn, bad_cs)
    want = [("Grant", "/Resources/Grant/Properties/Action", "FAILED", "FAIL")]
    assert errors == want, f"VALIDATION_ERROR events: expected {want!r}, got {errors!r}"
    partition = bad["StackId"].split(":")[1]
    missing_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{foreign_fn}"
    absent = _refusal(lambda: lam.get_function(FunctionName=foreign_fn))
    assert absent == ("ResourceNotFoundException", f"Function not found: {missing_arn}"), (
        f"the refused template's function exists or answered {absent!r}"
    )

    good = _settle_change_set(cfn, good_cs)
    assert good["Status"] == "CREATE_COMPLETE", (
        f"lambda:InvokeFunction change set ended {good['Status']!r}"
    )
    assert _validation_errors(cfn, good_cs) == [], "the lambda:InvokeFunction twin failed validation"
    cfn.execute_change_set(ChangeSetName=good_cs)
    status = _await_stack(cfn, good["StackId"], _SETTLED_STACK - {"REVIEW_IN_PROGRESS"})
    assert status == "CREATE_COMPLETE", f"the lambda:InvokeFunction twin's stack ended {status!r}"

    function_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{lambda_fn}"
    statements = json.loads(lam.get_policy(FunctionName=lambda_fn)["Policy"])["Statement"]
    got = [(s["Effect"], s["Action"], s["Principal"], s["Resource"]) for s in statements]
    want_grant = [("Allow", "lambda:InvokeFunction",
                   {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}, function_arn)]
    assert got == want_grant, f"resource policy statements: expected {want_grant!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
