"""cfn-lambda-permission-empty-action-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-permission-empty-action-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_STACK_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_INLINE = "def handler(event, context):\n    return len(event or {})\n"
_POLL_LIMIT_S = 420.0


def _doc(fn_name: str, account: str, action: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Exec": {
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
                    "Tags": _STACK_TAGS,
                },
            },
            "Target": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["Exec", "Arn"]},
                    "Code": {"ZipFile": _INLINE},
                    "Tags": _STACK_TAGS,
                },
            },
            "Grant": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {
                    "FunctionName": {"Ref": "Target"},
                    "Action": action,
                    "Principal": account,
                },
            },
        },
    })


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """AWS::Lambda::Permission requires a non-empty Action: an empty string fails validation on
    Action and nothing is created, while lambda:GetFunction lands in the function's policy.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    good_fn = ctx.unique_name("sim2real-act-ok-")
    empty_fn = ctx.unique_name("sim2real-act-bad-")
    good = _start(ctx, cfn, ctx.unique_name("sim2real-act-okstk-"), _doc(good_fn, ctx.account, "lambda:GetFunction"))
    empty = _start(ctx, cfn, ctx.unique_name("sim2real-act-badstk-"), _doc(empty_fn, ctx.account, ""))

    good_end = _until_done(ctx, cfn, good)
    assert good_end == "CREATE_COMPLETE", (
        f"the stack granting lambda:GetFunction ended {good_end!r}; failures: {_failed(cfn, good)!r}"
    )
    actions = [s["Action"] for s in json.loads(lam.get_policy(FunctionName=good_fn)["Policy"])["Statement"]]
    assert actions == ["lambda:GetFunction"], f"the function policy grants {actions!r}, expected ['lambda:GetFunction']"

    empty_end = _until_done(ctx, cfn, empty)
    assert empty_end == "ROLLBACK_COMPLETE", f"the empty-Action stack ended {empty_end!r}, expected ROLLBACK_COMPLETE"
    flagged = sorted({(e["LogicalResourceId"], e["ValidationPath"]) for e in _failed(cfn, empty) if e.get("ValidationPath")})
    want = [("Grant", "/Resources/Grant/Properties/Action")]
    assert flagged == want, f"validation flagged {flagged!r}, expected {want!r}"

    got = _rejection(lambda: lam.get_function_configuration(FunctionName=empty_fn))
    expect = (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{empty_fn}",
    )
    assert got == expect, f"the rejected stack's function answered {got!r}, expected {expect!r}"


def _start(ctx, cfn, name: str, body: str) -> str:
    stack = cfn.create_stack(
        StackName=name, TemplateBody=body, Capabilities=["CAPABILITY_IAM"], Tags=_STACK_TAGS,
    )["StackId"]
    ctx.on_cleanup(lambda stack=stack: _tear_down(ctx, cfn, stack))
    return stack


def _until_done(ctx, cfn, stack: str) -> str:
    """Poll to the first status that is not in progress; raise past the time limit."""
    have = ctx.time_left()
    limit = _POLL_LIMIT_S if have is None else max(5.0, min(_POLL_LIMIT_S, have - 10.0))
    end = time.monotonic() + limit
    while True:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {limit:.0f}s")
        time.sleep(3)


def _failed(cfn, stack: str) -> list:
    rows = []
    for page in cfn.get_paginator("describe_events").paginate(StackName=stack, Filters={"FailedEvents": True}):
        rows.extend(
            {k: e.get(k) for k in ("EventType", "LogicalResourceId", "ValidationName", "ValidationPath")}
            for e in page["OperationEvents"]
        )
    return rows


def _rejection(call):
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {out!r}")


def _tear_down(ctx, cfn, stack: str) -> None:
    if _until_done(ctx, cfn, stack) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack)
    last = _until_done(ctx, cfn, stack)
    if last != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
