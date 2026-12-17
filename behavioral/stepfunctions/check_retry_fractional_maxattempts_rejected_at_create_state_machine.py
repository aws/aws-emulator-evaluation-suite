"""retry-fractional-maxattempts-rejected-at-create-state-machine."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-fractional-maxattempts-rejected-at-create-state-machine"
GROUP = "retry"
SERVICES = ["stepfunctions"]

_STATE = "Tally"
_ERROR = "Tally.Mismatch"
_WHOLE = 1
_FRACTIONAL = 1.5


def _definition(attempts) -> str:
    """A Parallel state whose branch fails, retried up to ``attempts`` times one second apart."""
    branch = {"StartAt": "Abort", "States": {"Abort": {"Type": "Fail", "Error": _ERROR, "Cause": "totals differ"}}}
    return json.dumps({
        "StartAt": _STATE,
        "States": {
            _STATE: {
                "Type": "Parallel",
                "Branches": [branch],
                "Retry": [{"ErrorEquals": [_ERROR], "IntervalSeconds": 1, "MaxAttempts": attempts}],
                "End": True,
            }
        },
    })


def _absent_ok(undo, *missing: str):
    """A cleanup for ``undo`` that swallows only the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _scrap(sfn, arn: str) -> None:
    """DeleteStateMachine, tolerating only a machine that is already gone."""
    _absent_ok(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()


def _machine(sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine with a bounded backoff on the role's AccessDeniedException alone."""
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


def _rejection(ctx, sfn, call, owned: list) -> tuple:
    """(code, message) of the refused ``call``; a machine created anyway is cleaned up and fails the check."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    owned.append(made["stateMachineArn"])
    ctx.on_cleanup(lambda arn=made["stateMachineArn"]: _scrap(sfn, arn))
    raise AssertionError(f"CreateStateMachine accepted the definition: {made!r}")


def _ended(sfn, execution_arn: str, ctx) -> dict:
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
    _absent_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """MaxAttempts must be an integer: 1.5 is refused by CreateStateMachine and leaves no state
    machine, while the whole neighbour 1 is stored and reruns the failed state exactly once.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-att-")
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

    whole_name = ctx.unique_name("sim2real-sfn-att-")
    whole_arn = _machine(sfn, whole_name, _definition(_WHOLE), role_arn)
    owned.append(whole_arn)
    ctx.on_cleanup(lambda arn=whole_arn: _scrap(sfn, arn))
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(whole_name)}",
        whole_arn,
    ), f"stateMachineArn has an unexpected form: {whole_arn!r}"

    stored = json.loads(sfn.describe_state_machine(stateMachineArn=whole_arn)["definition"])
    kept = stored["States"][_STATE]["Retry"][0]["MaxAttempts"]
    assert kept == _WHOLE, f"stored MaxAttempts is {kept!r}, expected {_WHOLE}"

    execution_arn = sfn.start_execution(stateMachineArn=whole_arn, input="{}")["executionArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:execution:{re.escape(whole_name)}:[^:]+",
        execution_arn,
    ), f"executionArn has an unexpected form: {execution_arn!r}"
    final = _ended(sfn, execution_arn, ctx)
    assert (final["status"], final.get("error")) == ("FAILED", _ERROR), (
        f"execution ended {final['status']!r} with error {final.get('error')!r}, expected FAILED with {_ERROR!r}"
    )
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    runs = [e for page in pages for e in page["events"] if e["type"] == "ParallelStateStarted"]
    assert len(runs) == 1 + _WHOLE, f"{len(runs)} ParallelStateStarted events, expected 1 run plus {_WHOLE} retry"

    frac_name = ctx.unique_name("sim2real-sfn-att-")
    got = _rejection(ctx, sfn, lambda: sfn.create_state_machine(
        name=frac_name, definition=_definition(_FRACTIONAL), roleArn=role_arn,
        tags=[{"key": "sim2real", "value": CHECK}],
    ), owned)
    assert got == (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Expected value of type Integer "
        f"at /States/{_STATE}/Retry[0]/MaxAttempts'",
    ), f"MaxAttempts {_FRACTIONAL} was refused with {got!r}"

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
