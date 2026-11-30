"""intrinsic-json-to-string-edge-values-serialize-compactly."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-json-to-string-edge-values-serialize-compactly"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
         "Action": "sts:AssumeRole"}
    ],
}

_FIELDS = ("emptyObject", "emptyArray", "zero", "single", "emptyText", "unicode", "nested")

_DEFINITION = {
    "StartAt": "Encode",
    "States": {
        "Encode": {
            "Type": "Pass",
            "Parameters": {f"{f}.$": f"States.JsonToString($.{f})" for f in _FIELDS},
            "Next": "Decode",
        },
        "Decode": {
            "Type": "Pass",
            "Parameters": {"unicode.$": "States.StringToJson($.unicode)",
                           "single.$": "States.StringToJson($.single)"},
            "ResultPath": "$.decoded",
            "End": True,
        },
    },
}


def _gone(fn, *codes: str) -> None:
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _bounded(seconds: float, ctx) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 30.0))


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-jts-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="sim2real role assumed by a Pass-only state machine",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and wait until it leaves ACTIVE; no execution of it is running by then,
    and a deleting Pass-only machine never assumes its role again."""
    _gone(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status != "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still ACTIVE {budget_s}s after its delete")
        time.sleep(2)


def _make_machine(ctx, sfn, role_arn: str) -> str:
    """Create the machine; a role IAM has not yet propagated is retried a bounded number of times."""
    name = ctx.unique_name("sim2real-sfn-jts-")
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a, 30.0))
        return arn
    raise AssertionError("unreachable")


def _halt(sfn, arn: str) -> None:
    """Stop the execution only while it still runs; a finished one needs nothing."""
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="sim2real.teardown")


def _finish(ctx, sfn, machine: str, payload: dict) -> dict:
    run_arn = sfn.start_execution(
        stateMachineArn=machine, name=ctx.unique_name("run-"), input=json.dumps(payload)
    )["executionArn"]
    ctx.on_cleanup(lambda a=run_arn: _halt(sfn, a))
    budget = _bounded(90.0, ctx)
    deadline = time.monotonic() + budget
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget:.0f}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.JsonToString renders empty containers, zero, a one-element array, an empty string
    and non-ASCII text as compact JSON text, which States.StringToJson decodes back unchanged.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _make_machine(ctx, sfn, _make_role(ctx))

    word = "caf\u00e9 \u6f22\u5b57 \U0001f600"
    payload = {
        "emptyObject": {},
        "emptyArray": [],
        "zero": 0,
        "single": [7],
        "emptyText": "",
        "unicode": {"w": word},
        "nested": {"a": {"b": []}},
    }
    desc = _finish(ctx, sfn, machine, payload)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    encoded = {f: out[f] for f in _FIELDS}
    expected = {
        "emptyObject": "{}",
        "emptyArray": "[]",
        "zero": "0",
        "single": "[7]",
        "emptyText": '""',
        "unicode": '{"w":"' + word + '"}',
        "nested": '{"a":{"b":[]}}',
    }
    assert encoded == expected, f"encoded text {encoded!r}, expected {expected!r}"
    assert out["decoded"] == {"unicode": {"w": word}, "single": [7]}, (
        f"decoding the encoded text gave {out['decoded']!r}, not the original values"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
