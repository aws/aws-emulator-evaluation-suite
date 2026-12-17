"""retry-non-string-jitterstrategy-rejected-at-create-state-machine."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-non-string-jitterstrategy-rejected-at-create-state-machine"
GROUP = "retry"
SERVICES = ["stepfunctions"]

_STATE = "Spread"
_ERROR = "Spread.Busy"
_RETRIES = 2


def _definition(jitter) -> str:
    """A Parallel state whose branch fails, retried with the given JitterStrategy."""
    branch = {"StartAt": "Quit", "States": {"Quit": {"Type": "Fail", "Error": _ERROR, "Cause": "worker busy"}}}
    return json.dumps({
        "StartAt": _STATE,
        "States": {
            _STATE: {
                "Type": "Parallel",
                "Branches": [branch],
                "Retry": [{
                    "ErrorEquals": [_ERROR], "IntervalSeconds": 1, "BackoffRate": 1.0,
                    "MaxAttempts": _RETRIES, "JitterStrategy": jitter,
                }],
                "End": True,
            }
        },
    })


def _missing_is_fine(undo, *missing: str):
    """A cleanup that re-raises everything but the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _retire(sfn, arn: str) -> None:
    """DeleteStateMachine, tolerating only a machine that is already gone."""
    _missing_is_fine(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()


def _build(sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, waiting out only the role's IAM propagation with a bounded backoff."""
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


def _refused(ctx, sfn, call, owned: list) -> tuple:
    """(code, message) of the refused ``call``; an accepted machine is torn down and the check fails."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    owned.append(made["stateMachineArn"])
    ctx.on_cleanup(lambda arn=made["stateMachineArn"]: _retire(sfn, arn))
    raise AssertionError(f"CreateStateMachine accepted the definition: {made!r}")


def _finished(sfn, execution_arn: str, ctx) -> dict:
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
    _missing_is_fine(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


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
    """JitterStrategy takes a string: a boolean is refused by CreateStateMachine and leaves no state
    machine, while the string "FULL" is stored and its retrier still runs MaxAttempts retries.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-jit-")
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

    full_name = ctx.unique_name("sim2real-sfn-jit-")
    full_arn = _build(sfn, full_name, _definition("FULL"), role_arn)
    owned.append(full_arn)
    ctx.on_cleanup(lambda arn=full_arn: _retire(sfn, arn))
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(full_name)}",
        full_arn,
    ), f"stateMachineArn has an unexpected form: {full_arn!r}"

    stored = json.loads(sfn.describe_state_machine(stateMachineArn=full_arn)["definition"])
    kept = stored["States"][_STATE]["Retry"][0].get("JitterStrategy")
    assert kept == "FULL", f"stored JitterStrategy is {kept!r}, expected 'FULL'"

    execution_arn = sfn.start_execution(stateMachineArn=full_arn, input="{}")["executionArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:execution:{re.escape(full_name)}:[^:]+",
        execution_arn,
    ), f"executionArn has an unexpected form: {execution_arn!r}"
    final = _finished(sfn, execution_arn, ctx)
    assert (final["status"], final.get("error")) == ("FAILED", _ERROR), (
        f"execution ended {final['status']!r} with error {final.get('error')!r}, expected FAILED with {_ERROR!r}"
    )
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    runs = [e for page in pages for e in page["events"] if e["type"] == "ParallelStateStarted"]
    assert len(runs) == 1 + _RETRIES, f"{len(runs)} ParallelStateStarted events, expected 1 run plus {_RETRIES} retries"

    bool_name = ctx.unique_name("sim2real-sfn-jit-")
    got = _refused(ctx, sfn, lambda: sfn.create_state_machine(
        name=bool_name, definition=_definition(True), roleArn=role_arn,
        tags=[{"key": "sim2real", "value": CHECK}],
    ), owned)
    assert got == (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Expected value of type [STRING] "
        f"at /States/{_STATE}/Retry[0]/JitterStrategy'",
    ), f"JitterStrategy true was refused with {got!r}"

    partition = full_arn.split(":")[1]
    bool_arn = f"arn:{partition}:states:{ctx.region}:{ctx.account}:stateMachine:{bool_name}"
    try:
        leaked = sfn.describe_state_machine(stateMachineArn=bool_arn)
    except ClientError as exc:
        absent = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the refused definition left a state machine: status {leaked.get('status')!r}")
    assert absent == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{bool_arn}'"), (
        f"reading the refused machine gave {absent!r}"
    )

    gone = _read_after_delete(sfn, full_arn, ctx)
    assert gone == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{full_arn}'"), (
        f"once deleted, the state machine read back as {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
