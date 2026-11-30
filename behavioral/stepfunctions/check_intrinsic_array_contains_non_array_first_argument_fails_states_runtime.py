"""intrinsic-array-contains-non-array-first-argument-fails-states-runtime."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-contains-non-array-first-argument-fails-states-runtime"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _undo(fn, *gone):
    """A cleanup that runs ``fn`` and raises unless the error is one of the ``gone`` codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return call


def _seconds(ctx, cap: float) -> float:
    """A wait bound under the check's remaining budget, never below 10 s."""
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 30.0))


def _new_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-sfn-intr-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(ctx, sfn, arn: str, cap: float) -> None:
    """Delete the state machine and wait, backing off, until a read no longer finds it."""
    _undo(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    limit = _seconds(ctx, cap)
    deadline = time.monotonic() + limit
    pause = 1.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable {limit:.0f}s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _new_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    name = ctx.unique_name("sim2real-sfn-intr-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by the service.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=arn: _drop_machine(ctx, sfn, a, 60.0))
    return arn


def _finished(ctx, sfn, machine_arn: str, payload) -> dict:
    """Start one execution and return its description once it leaves RUNNING."""
    run_arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))[
        "executionArn"
    ]
    deadline = time.monotonic() + _seconds(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {_seconds(ctx, 90.0):.0f}s")
        time.sleep(1)


_STATE = "Probe"
_EXPR = "States.ArrayContains($.list, $.needle)"


def _history(sfn, run_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return [event for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.ArrayContains given a string or an object instead of an array fails the execution
    with States.Runtime in the state that called it; the same state with an array succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role_arn = _new_role(ctx, iam)
    definition = {
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Pass", "Parameters": {"hit.$": _EXPR}, "End": True}},
    }
    machine = _new_machine(ctx, sfn, role_arn, definition)
    good = {"list": ["ab", "cd"], "needle": "ab"}

    control = _finished(ctx, sfn, machine, good)
    assert control["status"] == "SUCCEEDED", (
        f"the array input ended {control['status']!r}: {control.get('cause')!r}"
    )
    assert json.loads(control["output"]) == {"hit": True}, f"control output {control['output']!r}"

    for label, wrong in (("string", "ab"), ("object", {"ab": 1})):
        desc = _finished(ctx, sfn, machine, {"list": wrong, "needle": "ab"})
        got = (desc["status"], desc.get("error"))
        assert got == ("FAILED", "States.Runtime"), f"a {label} first argument ended as {got!r}"
        # The cause is free text: grade only that it names the failing state and the function.
        cause = desc.get("cause") or ""
        assert f"'{_STATE}'" in cause and "States.ArrayContains" in cause, (
            f"the {label} run's cause does not name the state and the function: {cause!r}"
        )
        assert "output" not in desc, f"the failed {label} run still carries output {desc['output']!r}"
        events = _history(sfn, desc["executionArn"])
        kinds = [e["type"] for e in events]
        assert "PassStateExited" not in kinds, f"the {label} run left the state: {kinds!r}"
        failed = [e["executionFailedEventDetails"] for e in events if e["type"] == "ExecutionFailed"]
        assert failed == [{"error": "States.Runtime", "cause": cause}], (
            f"the {label} run's history records a different failure than its description: {failed!r}"
        )

    again = _finished(ctx, sfn, machine, good)
    assert again["status"] == "SUCCEEDED", f"the array input after the failures ended {again['status']!r}"
    assert json.loads(again["output"]) == {"hit": True}, f"repeat output {again['output']!r}"

    # Deleting a STANDARD state machine completes asynchronously; its role is removed only after.
    _drop_machine(ctx, sfn, machine, 240.0)
    try:
        sfn.start_execution(stateMachineArn=machine, input=json.dumps(good))
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("StartExecution on the deleted state machine was accepted")
    assert refused == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{machine}'"), (
        f"StartExecution on the deleted state machine answered {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
