"""intrinsic-array-get-item-index-or-array-of-wrong-type-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-get-item-index-or-array-of-wrong-type-fails-execution-rejected"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

# Every route reads the same two paths; only the input's types change between runs.
_CALL = "States.ArrayGetItem($.shelf, $.slot)"


def _seconds_left(ctx, fallback: float = 300.0) -> float:
    left = ctx.time_left()
    return fallback if left is None else left


def _ignore_gone(undo, *gone_codes: str):
    """Run ``undo``; only the named not-found codes are read as already deleted."""
    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return runner


def _wait_machine_absent(sfn, arn: str, budget_s: float) -> None:
    """Poll DescribeStateMachine until it answers StateMachineDoesNotExist."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable {budget_s:.0f}s after its delete")
        time.sleep(2.0)


def _remove_machine(sfn, arn: str, budget_s: float) -> None:
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    _wait_machine_absent(sfn, arn, budget_s)


def _remove_role_after_machines(iam, sfn, role: str, machines: list) -> None:
    """Delete the role only once no machine created with it can still be read."""
    for arn in machines:
        _wait_machine_absent(sfn, arn, 30.0)
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_machine(ctx, sfn, role_arn: str, definition: dict, machines: list) -> str:
    name = ctx.unique_name("sim2real-agi-type-")
    last = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc
            # A new role's trust policy has no readiness signal; back off before reusing it.
            time.sleep(min(1.5 * 2 ** attempt, 10.0))
            continue
        machines.append(arn)
        ctx.on_cleanup(lambda a=arn: _remove_machine(sfn, a, 40.0))
        return arn
    raise AssertionError(f"CreateStateMachine kept refusing the new role: {last!r}")


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="teardown")


def _run_to_end(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("exe-"), input=json.dumps(payload)
    )["executionArn"]
    ctx.on_cleanup(_ignore_gone(lambda a=exec_arn: _stop_if_running(sfn, a),
                                "ExecutionDoesNotExist"))
    deadline = time.monotonic() + max(20.0, min(120.0, _seconds_left(ctx) / 3))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution never left RUNNING: {desc!r}")
        time.sleep(1.0)


def _history(sfn, exec_arn: str) -> list:
    events: list = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        events.extend(page["events"])
    return events


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayGetItem fails the execution with States.Runtime when its index resolves to a
    string or its array argument resolves to an object; an array with an integer index succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    definition = {
        "StartAt": "Fetch",
        "States": {
            "Fetch": {"Type": "Pass", "Parameters": {"got.$": _CALL}, "Next": "After"},
            "After": {"Type": "Pass", "Result": "after-ran", "ResultPath": "$.tail", "End": True},
        },
    }

    role = ctx.unique_name("sim2real-agi-type-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda: _remove_role_after_machines(iam, sfn, role, machines))
    machine = _create_machine(ctx, sfn, role_arn, definition, machines)

    shelf = ["oak", "ash", "elm"]
    good = _run_to_end(ctx, sfn, machine, {"shelf": shelf, "slot": 1})
    assert good["status"] == "SUCCEEDED", (
        f"an array and integer index 1 must resolve, got {good['status']!r} {good.get('cause')!r}"
    )
    assert json.loads(good["output"]) == {"got": "ash", "tail": "after-ran"}, (
        f"expected item 'ash' then the next state, got output {good.get('output')!r}"
    )

    broken = {
        "string index": {"shelf": shelf, "slot": "1"},
        "object array": {"shelf": {"0": "oak", "1": "ash"}, "slot": 1},
    }
    for label, payload in broken.items():
        bad = _run_to_end(ctx, sfn, machine, payload)
        events = _history(sfn, bad["executionArn"])
        kinds = [e["type"] for e in events]
        entered = [e["id"] for e in events if e["type"] == "PassStateEntered"
                   and e["stateEnteredEventDetails"]["name"] == "Fetch"]
        assert bad["status"] == "FAILED" and len(entered) == 1, (
            f"{label}: expected FAILED after one entry into Fetch, got {bad['status']!r} "
            f"with history {kinds!r}"
        )
        want = (
            "States.Runtime",
            f"An error occurred while executing the state 'Fetch' (entered at the event id "
            f"#{entered[0]}). There was an error while evaluating the intrinsic function: "
            f"{_CALL}. Invalid arguments in States.ArrayGetItem",
        )
        got = (bad.get("error"), bad.get("cause"))
        assert got == want, f"{label}: expected {want!r}, got {got!r}"
        later = [e for e in events if e["type"] == "PassStateEntered"
                 and e["stateEnteredEventDetails"]["name"] == "After"]
        assert later == [] and "PassStateExited" not in kinds, (
            f"{label}: the run went past the failed lookup, history {kinds!r}"
        )
        assert kinds[-1] == "ExecutionFailed" and bad.get("output") is None, (
            f"{label}: expected a final ExecutionFailed and no output, got {kinds[-1]!r} "
            f"output {bad.get('output')!r}"
        )

    # Deletion of a machine can take minutes; the role is kept until it is gone.
    _remove_machine(sfn, machine, max(30.0, _seconds_left(ctx) - 45.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
