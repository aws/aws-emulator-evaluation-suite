"""intrinsic-json-merge-null-or-numeric-object-argument-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-json-merge-null-or-numeric-object-argument-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_FINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_PROBE = "Merge"


def _guarded(undo, *absent: str):
    """Run ``undo``; only the listed not-found codes count as already gone, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in absent:
                raise

    return call


def _budget(ctx, ceiling: float) -> float:
    remaining = ctx.time_left()
    return ceiling if remaining is None else max(40.0, min(ceiling, remaining - 40.0))


def _assumable_role(ctx) -> str:
    """A role only Step Functions may assume; Pass states reach no other service."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-mrg-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "states.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _gone(ctx, sfn, machine: str, ceiling: float = 50.0) -> None:
    """Delete the machine, then read it until it is no longer found, so its role outlives it."""
    _guarded(lambda: sfn.delete_state_machine(stateMachineArn=machine),
             "StateMachineDoesNotExist")()
    limit = _budget(ctx, ceiling)
    stop = time.monotonic() + limit
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=machine)
        except ClientError as err:
            if err.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"state machine still described {limit:.0f}s after deletion")
        time.sleep(2)


def _deploy(ctx, sfn, role_arn: str, definition: dict) -> str:
    name = ctx.unique_name("sim2real-sfn-mrg-")
    for attempt in range(9):
        try:
            machine = sfn.create_state_machine(
                name=name, roleArn=role_arn, type="STANDARD",
                definition=json.dumps(definition),
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as err:
            # A just-created role can take a few seconds before the service may assume it.
            if err.response["Error"]["Code"] != "AccessDeniedException" or attempt == 8:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda m=machine: _gone(ctx, sfn, m))
    return machine


def _outcome(ctx, sfn, machine: str, document: dict) -> dict:
    """Start one execution and describe it once it reaches a final status."""
    execution = sfn.start_execution(stateMachineArn=machine,
                                    input=json.dumps(document))["executionArn"]
    limit = _budget(ctx, 90.0)
    stop = time.monotonic() + limit
    while True:
        seen = sfn.describe_execution(executionArn=execution)
        if seen["status"] in _FINAL:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"execution still {seen['status']!r} after {limit:.0f}s")
        time.sleep(1)


def _event_types(sfn, execution: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution)
    return [event["type"] for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.JsonMerge fails the execution with States.Runtime when an object argument is null, a
    number or an array; two objects merge shallowly when the merge flag is false.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _deploy(ctx, sfn, _assumable_role(ctx), {
        "StartAt": _PROBE,
        "States": {
            _PROBE: {
                "Type": "Pass",
                "Parameters": {"merged.$": "States.JsonMerge($.base, $.patch, $.deep)"},
                "End": True,
            },
        },
    })

    base = {"size": "m", "tags": {"a": 1}}
    patch = {"tags": {"b": 2}, "qty": 4}
    ok = _outcome(ctx, sfn, machine, {"base": base, "patch": patch, "deep": False})
    assert ok["status"] == "SUCCEEDED", (
        f"merging two objects ended {ok['status']!r}: cause={ok.get('cause')!r}"
    )
    assert json.loads(ok["output"]) == {"merged": {"size": "m", "tags": {"b": 2}, "qty": 4}}, (
        f"a shallow merge produced {ok['output']!r}"
    )

    for label, document in (
        ("a null first argument", {"base": None, "patch": patch, "deep": False}),
        ("a numeric second argument", {"base": base, "patch": 7, "deep": False}),
        ("an array second argument", {"base": base, "patch": [patch], "deep": False}),
    ):
        bad = _outcome(ctx, sfn, machine, document)
        got = (bad["status"], bad.get("error"))
        assert got == ("FAILED", "States.Runtime"), (
            f"JsonMerge with {label} ended {got!r}, cause={bad.get('cause')!r}, "
            f"output={bad.get('output')!r}"
        )
        cause = bad.get("cause") or ""
        # The cause is service-worded; grade only that it names the state and the function.
        assert f"'{_PROBE}'" in cause and "States.JsonMerge" in cause, (
            f"JsonMerge with {label}: the cause names neither the state nor the function: "
            f"{cause!r}"
        )
        assert bad.get("output") is None, f"JsonMerge with {label} produced {bad.get('output')!r}"
        kinds = _event_types(sfn, bad["executionArn"])
        assert "PassStateEntered" in kinds and "PassStateExited" not in kinds, (
            f"JsonMerge with {label}: history should enter but never exit the state: {kinds!r}"
        )
        assert kinds[-1] == "ExecutionFailed", f"JsonMerge with {label}: last event {kinds[-1]!r}"

    # A STANDARD machine is deleted asynchronously; the role is removed only once it is gone.
    _gone(ctx, sfn, machine, 240.0)
    try:
        sfn.start_execution(stateMachineArn=machine, input="{}")
    except ClientError as err:
        refused = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    else:
        raise AssertionError("StartExecution on the deleted state machine was accepted")
    assert refused == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{machine}'"), (
        f"StartExecution on the deleted state machine answered {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
