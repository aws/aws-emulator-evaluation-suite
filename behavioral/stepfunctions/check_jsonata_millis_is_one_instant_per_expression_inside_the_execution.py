"""jsonata-millis-is-one-instant-per-expression-inside-the-execution."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-millis-is-one-instant-per-expression-inside-the-execution"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_FINISHED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}


def _wait_budget(ctx, cap_s: float) -> float:
    """A wait bounded by the runner's remaining time, never below a floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(15.0, min(cap_s, left - 30.0))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx) -> str:
    """A role Step Functions may assume; a machine of Pass states needs no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfnmillis-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str) -> None:
    """Delete the machine and confirm it left ACTIVE before its role is removed."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(15):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # With every execution finished, DELETING runs no workflow that still assumes the role.
        if status == "DELETING":
            return
        time.sleep(2)
    raise AssertionError(f"state machine still {status!r} after its delete")


def _make_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """Create the machine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfnmillis-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a))
        return arn
    raise AssertionError("unreachable")


def _execute(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution and poll DescribeExecution until it finishes."""
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("run-"), input=json.dumps(payload)
    )["executionArn"]
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _FINISHED:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)


def _epoch_ms(moment) -> int:
    return int(moment.timestamp() * 1000)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $millis() takes one instant per expression (repeat calls agree, their difference is
    zero, $now() names the same millisecond), taken no earlier than its state's EnteredTime and no
    later than the next state's, inside the execution's start and stop dates.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _make_role(ctx)
    output = {
        "triple": "{% [$millis(), $millis(), $millis()] %}",
        "zero": "{% $millis() - $millis() %}",
        "nowAgrees": "{% $toMillis($now()) = $millis() %}",
        "whole": "{% $millis() = $floor($millis()) %}",
        "typeName": "{% $type($millis()) %}",
        "entered": "{% $toMillis($states.context.State.EnteredTime) %}",
        "at": "{% $millis() %}",
    }
    after = {
        "clock": "{% $states.input %}",
        "nextEntered": "{% $toMillis($states.context.State.EnteredTime) %}",
    }
    # The Wait puts a second between the execution start and the Clock state, so an instant
    # taken at the start cannot land inside the Clock state's window.
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Hold",
        "States": {
            "Hold": {"Type": "Wait", "Seconds": 1, "Next": "Clock"},
            "Clock": {"Type": "Pass", "Output": output, "Next": "After"},
            "After": {"Type": "Pass", "Output": after, "End": True},
        },
    }
    machine = _make_machine(ctx, sfn, role_arn, definition)
    done = _execute(ctx, sfn, machine, {})
    assert done["status"] == "SUCCEEDED", (
        f"the execution must succeed, got {done['status']!r} cause={done.get('cause')!r}"
    )
    final = json.loads(done["output"])
    got = final["clock"]
    assert got["typeName"] == "number", f"$type($millis()) was {got['typeName']!r}"
    triple = got["triple"]
    assert len(triple) == 3 and len(set(triple)) == 1, (
        f"three $millis() calls in one expression must agree, got {triple!r}"
    )
    assert got["zero"] == 0, f"$millis() - $millis() must be 0, got {got['zero']!r}"
    assert got["nowAgrees"] is True, f"$toMillis($now()) = $millis() gave {got['nowAgrees']!r}"
    assert got["whole"] is True, f"$millis() must be a whole number, got {got['whole']!r}"

    at, entered, next_entered = got["at"], got["entered"], final["nextEntered"]
    assert entered <= at <= next_entered, (
        f"$millis() {at!r} must lie between its state's EnteredTime {entered!r} and the next "
        f"state's EnteredTime {next_entered!r}"
    )
    started, stopped = _epoch_ms(done["startDate"]), _epoch_ms(done["stopDate"])
    assert started < at <= stopped, (
        f"$millis() {at!r} must fall after the execution start {started} and by its stop {stopped}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
