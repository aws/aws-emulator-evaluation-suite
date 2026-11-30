"""intrinsic-array-range-with-a-string-bound-fails-the-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-range-with-a-string-bound-fails-the-execution-rejected"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_STATE = "BuildRange"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 30.0))


def _execution_role(ctx) -> str:
    """A role Step Functions may assume; a Pass-only machine needs no permissions on it."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-arrrange-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and wait until it reads DELETING or is gone, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _wait_budget(ctx, 45.0)
    while True:
        try:
            # Every execution already ended, so a DELETING machine no longer assumes the role.
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine neither DELETING nor gone after its delete")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    name = ctx.unique_name("sim2real-arrrange-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by the service until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda a=arn: _drop_machine(ctx, sfn, a), "StateMachineDoesNotExist"))
    return arn


def _finish(ctx, sfn, sm_arn: str, payload: dict) -> dict:
    """Start one execution with ``payload`` and poll it to a terminal status."""
    ex_arn = sfn.start_execution(stateMachineArn=sm_arn, name=ctx.unique_name("range-"),
                                 input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=ex_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after its wait; last read {desc!r}")
        time.sleep(1)


def _history(sfn, ex_arn: str) -> list[dict]:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=ex_arn)
    return [e for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayRange fails the execution with States.Runtime when its start is the string "1",
    while the same machine with the number 1 builds the inclusive range.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)
    definition = {
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Pass",
                            "Parameters": {"r.$": "States.ArrayRange($.first, 7, 2)"},
                            "End": True}},
    }
    sm_arn = _machine(ctx, sfn, role_arn, definition)

    good = _finish(ctx, sfn, sm_arn, {"first": 1})
    assert good["status"] == "SUCCEEDED", (
        f"ArrayRange(1, 7, 2) must succeed, got {good['status']!r} "
        f"error={good.get('error')!r} cause={good.get('cause')!r}"
    )
    want = list(range(1, 7 + 1, 2))
    assert json.loads(good["output"]) == {"r": want}, (
        f"ArrayRange(1, 7, 2) must be {{'r': {want!r}}}, got {good.get('output')!r}"
    )

    bad = _finish(ctx, sfn, sm_arn, {"first": "1"})
    events = _history(sfn, bad["executionArn"])
    types = [e["type"] for e in events]
    entered = [e["id"] for e in events if e["type"] == "PassStateEntered"]
    assert len(entered) == 1 and "PassStateExited" not in types, (
        f"the failure must happen inside the one Pass state, before it exits; history was {types!r}"
    )
    assert types[-1] == "ExecutionFailed", f"history must end in ExecutionFailed, got {types!r}"
    want_cause = (
        f"An error occurred while executing the state '{_STATE}' (entered at the event id "
        f"#{entered[0]}). There was an error while evaluating the intrinsic function: "
        "States.ArrayRange($.first, 7, 2). Invalid arguments in States.ArrayRange"
    )
    got = (bad["status"], bad.get("error"), bad.get("cause"))
    assert got == ("FAILED", "States.Runtime", want_cause), (
        f"ArrayRange with a string start must fail with States.Runtime and cause {want_cause!r}, "
        f"got {got!r}"
    )
    assert "output" not in bad, f"a failed execution must carry no output, got {bad.get('output')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
