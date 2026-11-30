"""cfn-lambda-permission-event-source-token-over-256-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-permission-event-source-token-over-256-chars-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_CODE = "def handler(event, context):\n    return 'token-gated'\n"
_TOKEN_MAX = 256
_WAIT_CAP_S = 420.0


def _template(fn_name: str, account: str, token: str) -> str:
    assume = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "RunRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {"AssumeRolePolicyDocument": assume, "Tags": _LABEL},
            },
            "Gated": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["RunRole", "Arn"]},
                    "Code": {"ZipFile": _CODE},
                    "Tags": _LABEL,
                },
            },
            "TokenGrant": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {
                    "FunctionName": {"Ref": "Gated"},
                    "Action": "lambda:InvokeFunction",
                    "Principal": account,
                    "EventSourceToken": token,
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
    """AWS::Lambda::Permission EventSourceToken is capped at 256 characters: 257 fails validation on
    that property and nothing deploys, while exactly 256 lands as the policy's token condition.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    at_cap = "t" * _TOKEN_MAX
    past_cap = "t" * (_TOKEN_MAX + 1)
    ok_fn = ctx.unique_name("sim2real-est-ok-")
    bad_fn = ctx.unique_name("sim2real-est-bad-")
    ok_stack = _create(ctx, cfn, ctx.unique_name("sim2real-est-okstk-"), _template(ok_fn, ctx.account, at_cap))
    bad_stack = _create(ctx, cfn, ctx.unique_name("sim2real-est-badstk-"), _template(bad_fn, ctx.account, past_cap))

    # At the cap: the grant is written and carries the full token as its condition.
    ok_status = _wait(ctx, cfn, ok_stack)
    assert ok_status == "CREATE_COMPLETE", (
        f"the {_TOKEN_MAX}-character token stack ended {ok_status!r}; failures: {_failures(cfn, ok_stack)!r}"
    )
    statements = json.loads(lam.get_policy(FunctionName=ok_fn)["Policy"])["Statement"]
    conditions = [s.get("Condition") for s in statements]
    want_cond = [{"StringEquals": {"lambda:EventSourceToken": at_cap}}]
    assert conditions == want_cond, (
        f"the function policy's conditions were {conditions!r}, expected one token condition of "
        f"{_TOKEN_MAX} characters"
    )

    # One past the cap: validation names the token property and the stack rolls back.
    bad_status = _wait(ctx, cfn, bad_stack)
    assert bad_status == "ROLLBACK_COMPLETE", (
        f"the {_TOKEN_MAX + 1}-character token stack ended {bad_status!r}, expected ROLLBACK_COMPLETE"
    )
    paths = sorted({(e["LogicalResourceId"], e["ValidationPath"])
                    for e in _failures(cfn, bad_stack) if e.get("ValidationPath")})
    want_paths = [("TokenGrant", "/Resources/TokenGrant/Properties/EventSourceToken")]
    assert paths == want_paths, f"validation flagged {paths!r}, expected {want_paths!r}"

    got = _err(lambda: lam.get_function_configuration(FunctionName=bad_fn))
    expect = (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{bad_fn}",
    )
    assert got == expect, f"the rolled-back stack's function answered GetFunctionConfiguration with {got!r}, expected {expect!r}"


def _create(ctx, cfn, name: str, body: str) -> str:
    sid = cfn.create_stack(
        StackName=name, TemplateBody=body, Capabilities=["CAPABILITY_IAM"], Tags=_LABEL,
    )["StackId"]
    ctx.on_cleanup(lambda sid=sid: _remove(ctx, cfn, sid))
    return sid


def _wait(ctx, cfn, sid: str) -> str:
    """The stack's first status that is not *_IN_PROGRESS, polled within the check's time."""
    remaining = ctx.time_left()
    cap = _WAIT_CAP_S if remaining is None else max(5.0, min(_WAIT_CAP_S, remaining - 10.0))
    stop = time.monotonic() + cap
    while True:
        status = cfn.describe_stacks(StackName=sid)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r} after {cap:.0f}s")
        time.sleep(3)


def _failures(cfn, sid: str) -> list:
    out = []
    for page in cfn.get_paginator("describe_events").paginate(StackName=sid, Filters={"FailedEvents": True}):
        for e in page["OperationEvents"]:
            out.append({k: e.get(k) for k in ("EventType", "LogicalResourceId", "ValidationName",
                                              "ValidationStatus", "ValidationPath")})
    return out


def _err(call):
    """(code, message) of the refusal; an accepted call fails the check."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, it returned {resp!r}")


def _remove(ctx, cfn, sid: str) -> None:
    if _wait(ctx, cfn, sid) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=sid)
    final = _wait(ctx, cfn, sid)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
