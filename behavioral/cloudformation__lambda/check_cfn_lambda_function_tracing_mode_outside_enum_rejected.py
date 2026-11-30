"""cfn-lambda-function-tracing-mode-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-function-tracing-mode-outside-enum-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = "def handler(event, context):\n    return {'mode': 'traced'}\n"
_SETTLE_CAP_S = 420.0


def _stack_body(fn_name: str, mode: str) -> str:
    trust = {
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
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {"AssumeRolePolicyDocument": trust, "Tags": _LABEL},
            },
            "Traced": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "TracingConfig": {"Mode": mode},
                    "Tags": _LABEL,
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
    """AWS::Lambda::Function TracingConfig.Mode accepts only Active or PassThrough: a stack naming
    another mode fails validation on that property and creates no function, while PassThrough deploys.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    ok_fn = ctx.unique_name("sim2real-trc-ok-")
    bad_fn = ctx.unique_name("sim2real-trc-bad-")
    ok_stack = _launch(ctx, cfn, ctx.unique_name("sim2real-trc-okstk-"), _stack_body(ok_fn, "PassThrough"))
    bad_stack = _launch(ctx, cfn, ctx.unique_name("sim2real-trc-badstk-"), _stack_body(bad_fn, "Disabled"))

    # Legal neighbour: PassThrough deploys and the function carries it.
    ok_status = _settle(ctx, cfn, ok_stack)
    assert ok_status == "CREATE_COMPLETE", (
        f"the PassThrough stack ended {ok_status!r}, expected CREATE_COMPLETE; "
        f"failed events: {_failed_events(cfn, ok_stack)!r}"
    )
    mode = lam.get_function_configuration(FunctionName=ok_fn)["TracingConfig"]["Mode"]
    assert mode == "PassThrough", f"the deployed function reports TracingConfig.Mode={mode!r}, expected 'PassThrough'"

    # The one change: Mode outside the enum.
    bad_status = _settle(ctx, cfn, bad_stack)
    assert bad_status == "ROLLBACK_COMPLETE", (
        f"the stack with Mode 'Disabled' ended {bad_status!r}, expected ROLLBACK_COMPLETE"
    )
    flagged = _validation_paths(cfn, bad_stack)
    want = [("Traced", "/Resources/Traced/Properties/TracingConfig/Mode")]
    assert flagged == want, f"validation failures were {flagged!r}, expected {want!r}"

    got = _refusal(lambda: lam.get_function(FunctionName=bad_fn))
    expect = (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{bad_fn}",
    )
    assert got == expect, f"GetFunction on the rejected stack's function answered {got!r}, expected {expect!r}"


def _launch(ctx, cfn, name: str, body: str) -> str:
    """Create stack ``name`` and register its deletion before anything is asserted."""
    stack_id = cfn.create_stack(
        StackName=name, TemplateBody=body, Capabilities=["CAPABILITY_IAM"], Tags=_LABEL,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(ctx, cfn, sid))
    return stack_id


def _settle(ctx, cfn, stack_id: str) -> str:
    """Poll the stack until it leaves every *_IN_PROGRESS status; return that status."""
    left = ctx.time_left()
    cap = _SETTLE_CAP_S if left is None else max(5.0, min(_SETTLE_CAP_S, left - 10.0))
    deadline = time.monotonic() + cap
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {cap:.0f}s")
        time.sleep(3)


def _failed_events(cfn, stack_id: str) -> list:
    events = []
    for page in cfn.get_paginator("describe_events").paginate(
        StackName=stack_id, Filters={"FailedEvents": True}
    ):
        events.extend(page["OperationEvents"])
    return [
        {k: e.get(k) for k in ("EventType", "LogicalResourceId", "ResourceStatus",
                               "ValidationName", "ValidationStatus", "ValidationPath")}
        for e in events
    ]


def _validation_paths(cfn, stack_id: str) -> list:
    """(logical id, property path) of each failed validation event, sorted."""
    return sorted(
        (e["LogicalResourceId"], e["ValidationPath"])
        for e in _failed_events(cfn, stack_id)
        if e.get("ValidationPath")
    )


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _drop_stack(ctx, cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end state raises."""
    status = _settle(ctx, cfn, stack_id)
    if status == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    status = _settle(ctx, cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
