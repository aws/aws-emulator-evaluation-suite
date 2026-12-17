"""retry-fractional-intervalseconds-rejected-at-create-state-machine."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-fractional-intervalseconds-rejected-at-create-state-machine"
GROUP = "retry"
SERVICES = ["stepfunctions"]

_STATE = "Collect"
_ERROR = "Collect.Empty"
_WHOLE_S = 5
_FRACTIONAL_S = 5.5


def _definition(interval) -> str:
    """A Parallel state whose branch fails, retried once after ``interval`` seconds."""
    branch = {"StartAt": "Bail", "States": {"Bail": {"Type": "Fail", "Error": _ERROR, "Cause": "nothing gathered"}}}
    return json.dumps({
        "StartAt": _STATE,
        "States": {
            _STATE: {
                "Type": "Parallel",
                "Branches": [branch],
                "Retry": [{"ErrorEquals": [_ERROR], "IntervalSeconds": interval, "MaxAttempts": 1}],
                "End": True,
            }
        },
    })


def _gone_ok(undo, *missing: str):
    """A cleanup running ``undo``; only the resource's own not-found codes count as done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _erase_machine(sfn, arn: str) -> None:
    """DeleteStateMachine, tolerating only a machine that is already gone."""
    _gone_ok(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()


def _create(sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, backing off only while the new role cannot yet be assumed."""
    pause = 1.0
    tries = 0
    while True:
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            tries += 1
            if exc.response["Error"]["Code"] != "AccessDeniedException" or tries >= 10:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _refusal(ctx, sfn, call, owned: list) -> tuple:
    """The (code, message) ``call`` is refused with; a machine it creates anyway is removed and reported."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    owned.append(made["stateMachineArn"])
    ctx.on_cleanup(lambda arn=made["stateMachineArn"]: _erase_machine(sfn, arn))
    raise AssertionError(f"CreateStateMachine accepted the definition: {made!r}")


def _settled(sfn, execution_arn: str, ctx) -> dict:
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 40))
    stop_at = time.monotonic() + cap
    while True:
        seen = sfn.describe_execution(executionArn=execution_arn)
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > stop_at:
            raise AssertionError(f"execution still RUNNING after {cap:.0f} s")
        time.sleep(1)


def _drop_role_after_machines(iam, sfn, role: str, machines: list) -> None:
    """Delete ``role`` only when none of ``machines`` reads back any more; otherwise keep it and raise."""
    stop_at = time.monotonic() + 45
    for machine in machines:
        while True:
            try:
                sfn.describe_state_machine(stateMachineArn=machine)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
                break
            if time.monotonic() > stop_at:
                raise AssertionError("role left in place: a state machine that uses it is still deleting")
            time.sleep(2)
    _gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _read_after_delete(sfn, arn: str, ctx) -> tuple:
    """DeleteStateMachine, then the (code, message) a read answers once the machine is gone."""
    sfn.delete_state_machine(stateMachineArn=arn)
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 60))
    stop_at = time.monotonic() + cap
    while True:
        try:
            seen = sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > stop_at:
            raise AssertionError(f"state machine still reads {seen.get('status')!r} {cap:.0f} s after its delete")
        time.sleep(2)


# timing:real-time — workflow: 5 s https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """IntervalSeconds must be an integer: 5.5 is refused by CreateStateMachine and leaves no state
    machine, while the whole neighbour 5 is stored and spaces its one retry at least 5 s out.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-intv-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    owned: list = []
    ctx.on_cleanup(lambda: _drop_role_after_machines(iam, sfn, role, owned))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned Arn {role_arn!r}, not the ARN of role {role!r}"
    )

    whole_name = ctx.unique_name("sim2real-sfn-intv-")
    whole_arn = _create(sfn, whole_name, _definition(_WHOLE_S), role_arn)
    owned.append(whole_arn)
    ctx.on_cleanup(lambda arn=whole_arn: _erase_machine(sfn, arn))
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(whole_name)}",
        whole_arn,
    ), f"stateMachineArn has an unexpected form: {whole_arn!r}"

    stored = json.loads(sfn.describe_state_machine(stateMachineArn=whole_arn)["definition"])
    kept = stored["States"][_STATE]["Retry"][0]["IntervalSeconds"]
    assert kept == _WHOLE_S, f"stored IntervalSeconds is {kept!r}, expected {_WHOLE_S}"

    execution_arn = sfn.start_execution(stateMachineArn=whole_arn, input="{}")["executionArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:execution:{re.escape(whole_name)}:[^:]+",
        execution_arn,
    ), f"executionArn has an unexpected form: {execution_arn!r}"
    final = _settled(sfn, execution_arn, ctx)
    assert (final["status"], final.get("error")) == ("FAILED", _ERROR), (
        f"execution ended {final['status']!r} with error {final.get('error')!r}, expected FAILED with {_ERROR!r}"
    )
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    runs = [e["timestamp"] for page in pages for e in page["events"] if e["type"] == "ParallelStateStarted"]
    assert len(runs) == 2, f"{len(runs)} ParallelStateStarted events, expected 1 run plus 1 retry"
    wait = (runs[1] - runs[0]).total_seconds()
    assert wait >= _WHOLE_S, f"the retry came {wait:.2f} s after the run, before IntervalSeconds {_WHOLE_S}"

    frac_name = ctx.unique_name("sim2real-sfn-intv-")
    got = _refusal(ctx, sfn, lambda: sfn.create_state_machine(
        name=frac_name, definition=_definition(_FRACTIONAL_S), roleArn=role_arn,
        tags=[{"key": "sim2real", "value": CHECK}],
    ), owned)
    assert got == (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Expected value of type Integer "
        f"at /States/{_STATE}/Retry[0]/IntervalSeconds'",
    ), f"IntervalSeconds {_FRACTIONAL_S} was refused with {got!r}"

    partition = whole_arn.split(":")[1]
    frac_arn = f"arn:{partition}:states:{ctx.region}:{ctx.account}:stateMachine:{frac_name}"
    try:
        leaked = sfn.describe_state_machine(stateMachineArn=frac_arn)
    except ClientError as exc:
        absent = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the refused definition left a state machine: status {leaked.get('status')!r}")
    assert absent == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{frac_arn}'"), (
        f"reading the refused machine gave {absent!r}"
    )

    gone = _read_after_delete(sfn, whole_arn, ctx)
    assert gone == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{whole_arn}'"), (
        f"once deleted, the state machine read back as {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
