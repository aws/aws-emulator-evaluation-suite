"""deploy-lambda-url-cors-expose-header-over-1024-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-url-cors-expose-header-over-1024-chars-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_MEMBER = "ExposeHeaders"
_AT_LIMIT = "X-" + "e" * 1022
_OVER_LIMIT = "X-" + "e" * 1023
_STACK_BUDGET_S = 420.0
_SOURCE = "def handler(event, context):\n    return {'statusCode': 204}\n"


def _template(function_name: str, header: str) -> str:
    """A role, a zip function built from inline source, and an IAM-authorized URL on it."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "lambda.amazonaws.com"}}],
                    },
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            "Handler": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            "Endpoint": {
                "Type": "AWS::Lambda::Url",
                "Properties": {
                    "TargetFunctionArn": {"Fn::GetAtt": ["Handler", "Arn"]},
                    "AuthType": "AWS_IAM",
                    "Cors": {"AllowOrigins": ["https://example.com"], _MEMBER: [header]},
                },
            },
        },
    })


def _until(read, done, what: str, budget_s: float = _STACK_BUDGET_S):
    """Call read() every 3 s until done(value); raise naming the last value past budget_s."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(3)


def _status(cfn, stack: str) -> str:
    """The stack's status, or GONE when CloudFormation no longer knows the name."""
    try:
        return cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"].get("Message") == f"Stack with id {stack} does not exist":
            return "GONE"
        raise


def _remove_stack(cfn, stack: str) -> None:
    """Delete the stack once it is idle and wait until it is gone; DELETE_FAILED raises."""
    state = _until(lambda: _status(cfn, stack),
                   lambda s: s == "REVIEW_IN_PROGRESS" or not s.endswith("_IN_PROGRESS"),
                   f"stack {stack} idle before delete")
    if state in ("GONE", "DELETE_COMPLETE"):
        return
    cfn.delete_stack(StackName=stack)
    final = _until(lambda: _status(cfn, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                   f"stack {stack} deleted")
    if final != "GONE":
        raise AssertionError(f"stack {stack} ended {final} instead of being deleted")


def _propose(ctx, cfn, stack: str, function_name: str, header: str) -> tuple:
    """Create a CREATE change set for the template; return its settled (Status, StatusReason)."""
    change_set = ctx.unique_name("sim2real-xsvc-cs-")
    cfn.create_change_set(
        StackName=stack, ChangeSetName=change_set, ChangeSetType="CREATE",
        TemplateBody=_template(function_name, header), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda s=stack: _remove_stack(cfn, s))

    def read():
        d = cfn.describe_change_set(StackName=stack, ChangeSetName=change_set)
        return d["Status"], d.get("StatusReason")

    outcome = _until(read, lambda o: o[0] in ("CREATE_COMPLETE", "FAILED"),
                     f"change set {change_set} settled", budget_s=180.0)
    return change_set, outcome


def _refusal(fn) -> tuple:
    """The (code, message) a call is refused with; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::Lambda::Url whose Cors.ExposeHeaders holds a 1025-character header fails the change
    set's property validation and no function exists; a 1024-character header deploys and reads back.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    ok_fn = ctx.unique_name("sim2real-xsvc-urlexp-ok-")
    ok_stack = ctx.unique_name("sim2real-xsvc-urlexp-ok-")
    ok_cs, (ok_status, ok_reason) = _propose(ctx, cfn, ok_stack, ok_fn, _AT_LIMIT)
    assert ok_status == "CREATE_COMPLETE", (
        f"a {len(_AT_LIMIT)}-character {_MEMBER} entry must pass validation; change set ended "
        f"{ok_status!r} ({ok_reason!r})"
    )
    cfn.execute_change_set(StackName=ok_stack, ChangeSetName=ok_cs)
    deployed = _until(lambda: _status(cfn, ok_stack), lambda s: not s.endswith("_IN_PROGRESS"),
                      f"stack {ok_stack} created")
    assert deployed == "CREATE_COMPLETE", f"the at-limit stack ended {deployed!r}, not CREATE_COMPLETE"
    cors = lam.get_function_url_config(FunctionName=ok_fn)["Cors"]
    held = cors.get(_MEMBER, [])
    assert held == [_AT_LIMIT.lower()], (
        f"Lambda must hold the deployed {_MEMBER} entry, lowercased, at full length; read back "
        f"{[(h[:6], len(h)) for h in held]!r} as (prefix, length)"
    )

    bad_fn = ctx.unique_name("sim2real-xsvc-urlexp-bad-")
    bad_stack = ctx.unique_name("sim2real-xsvc-urlexp-bad-")
    bad_cs, (bad_status, bad_reason) = _propose(ctx, cfn, bad_stack, bad_fn, _OVER_LIMIT)
    assert bad_status == "FAILED", (
        f"a {len(_OVER_LIMIT)}-character {_MEMBER} entry must fail validation; change set ended "
        f"{bad_status!r} ({bad_reason!r})"
    )
    events = [
        e for page in cfn.get_paginator("describe_events").paginate(
            StackName=bad_stack, ChangeSetName=bad_cs)
        for e in page["OperationEvents"] if e["EventType"] == "VALIDATION_ERROR"
    ]
    where = [(e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationStatus"))
             for e in events]
    assert where == [("Endpoint", "AWS::Lambda::Url", "FAILED")], (
        f"exactly one failed validation on the Url resource was expected; got {where!r}"
    )
    pointer = f"#/Cors/{_MEMBER}/0:"
    reason = events[0].get("ValidationStatusReason") or ""
    assert reason.split(" ", 1)[0] == pointer, (
        f"the validation must point at the first {_MEMBER} entry ({pointer!r}); got {reason!r}"
    )
    assert _status(cfn, bad_stack) == "REVIEW_IN_PROGRESS", (
        f"a failed change set must leave its stack unexecuted; it is {_status(cfn, bad_stack)!r}"
    )

    got = _refusal(lambda: lam.get_function(FunctionName=bad_fn))
    want = ("ResourceNotFoundException",
            f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{bad_fn}")
    assert got == want, f"the refused template must create no function; GetFunction gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
