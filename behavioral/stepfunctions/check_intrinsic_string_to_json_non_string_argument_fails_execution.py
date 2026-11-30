"""intrinsic-string-to-json-non-string-argument-fails-execution."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-string-to-json-non-string-argument-fails-execution"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
         "Action": "sts:AssumeRole"}
    ],
}

_DEFINITION = {
    "StartAt": "Decode",
    "States": {
        "Decode": {
            "Type": "Pass",
            "Parameters": {"parsed.$": "States.StringToJson($.payload)"},
            "Next": "Done",
        },
        "Done": {"Type": "Succeed"},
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
    name = ctx.unique_name("sim2real-sfn-stjt-")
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
    name = ctx.unique_name("sim2real-sfn-stjt-")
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


def _entered(sfn, run_arn: str) -> dict:
    """Event id of each state's entry in the execution history, by state name."""
    seen = {}
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn):
        for event in page["events"]:
            details = event.get("stateEnteredEventDetails")
            if details:
                seen.setdefault(details["name"], event["id"])
    return seen


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.StringToJson handed an object instead of JSON text fails the execution with
    States.Runtime before the next state, while the same object written as text decodes.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _make_machine(ctx, sfn, _make_role(ctx))

    good = _finish(ctx, sfn, machine, {"payload": '{"n": 1}'})
    assert good["status"] == "SUCCEEDED", (
        f"the text argument ended {good['status']!r}: error={good.get('error')!r} "
        f"cause={good.get('cause')!r}"
    )
    assert json.loads(good["output"]) == {"parsed": {"n": 1}}, (
        f"the text argument decoded to {good['output']!r}"
    )

    bad = _finish(ctx, sfn, machine, {"payload": {"n": 1}})
    assert bad["status"] == "FAILED", f"the object argument ended {bad['status']!r}"
    entered = _entered(sfn, bad["executionArn"])
    assert "Decode" in entered and "Done" not in entered, (
        f"states entered on the failing run: {sorted(entered)!r}"
    )
    got = (bad.get("error"), bad.get("cause"))
    want = (
        "States.Runtime",
        f"An error occurred while executing the state 'Decode' (entered at the event id "
        f"#{entered['Decode']}). There was an error while evaluating the intrinsic function: "
        "States.StringToJson($.payload). Invalid arguments in States.StringToJson",
    )
    assert got == want, f"error and cause {got!r}, expected {want!r}"
    assert bad.get("output") is None, f"the failed run produced output {bad.get('output')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
