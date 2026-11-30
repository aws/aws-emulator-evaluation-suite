"""intrinsic-uuid-ignores-a-supplied-argument."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-uuid-ignores-a-supplied-argument"
GROUP = "intrinsic-functions"
SERVICES = ["stepfunctions"]

_V4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_FIELDS = {"bare": "States.UUID()", "pathArg": "States.UUID($.seed)",
           "literalArg": "States.UUID('abc')"}


def _drop(undo, *gone: str):
    """Cleanup running ``undo``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _states_role(ctx, sfn, machines: list) -> str:
    """A role only Step Functions may assume, deleted once every machine in ``machines`` is gone."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-uuidarg-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": "uuid-argument"}],
    )["Role"]["Arn"]

    def retire() -> None:
        _await_gone(sfn, machines, 50.0)
        _drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(retire)
    return arn


def _machine(ctx, sfn, role_arn: str, machines: list) -> str:
    """A machine whose first Pass state evaluates every UUID form, then hands off to a second."""
    definition = {
        "StartAt": "Mint",
        "States": {
            "Mint": {"Type": "Pass",
                     "Parameters": {f"{k}.$": v for k, v in _FIELDS.items()},
                     "Next": "After"},
            "After": {"Type": "Pass", "End": True},
        },
    }
    name = ctx.unique_name("sim2real-uuidarg-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": "uuid-argument"}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role can take a few seconds to become assumable.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    machines.append(arn)
    ctx.on_cleanup(lambda: _delete_machine(sfn, arn))
    return arn


def _delete_machine(sfn, arn: str) -> None:
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise


def _await_gone(sfn, arns: list, budget_s: float) -> None:
    """Poll until every machine in ``arns`` reads as not found; deletion finishes asynchronously."""
    deadline = time.monotonic() + budget_s
    pending = list(arns)
    while pending:
        for arn in list(pending):
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
                pending.remove(arn)
        if not pending:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(pending)} state machine(s) still present {budget_s:.0f}s after delete"
            )
        time.sleep(2)


def _retire(ctx, sfn, machines: list) -> None:
    """Delete this check's machines and wait for them to go, while the check's budget allows."""
    for arn in machines:
        _delete_machine(sfn, arn)
    left = ctx.time_left()
    _await_gone(sfn, machines, 180.0 if left is None else max(10.0, min(240.0, left - 70.0)))


def _finish(ctx, sfn, sm_arn: str, payload: dict) -> dict:
    """Start one execution and poll it to a terminal status."""
    started = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))
    exec_arn = started["executionArn"]
    ctx.on_cleanup(
        _drop(lambda: sfn.stop_execution(executionArn=exec_arn), "ExecutionDoesNotExist")
    )
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(90.0, left - 30.0)))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at the deadline")
        time.sleep(1)


def _entered(sfn, exec_arn: str) -> list:
    names = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        for ev in page["events"]:
            det = ev.get("stateEnteredEventDetails")
            if det:
                names.append(det["name"])
    return names


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.UUID given a path or a literal argument is still accepted and mints a fresh v4 UUID
    per call, never one derived from the argument: two runs on one input differ.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machines: list = []
    sm_arn = _machine(ctx, sfn, _states_role(ctx, sfn, machines), machines)

    outputs = []
    for _ in range(2):
        desc = _finish(ctx, sfn, sm_arn, {"seed": 7})
        assert desc["status"] == "SUCCEEDED", (
            f"every States.UUID form must evaluate, got {desc['status']!r} "
            f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
        )
        entered = _entered(sfn, desc["executionArn"])
        assert entered == ["Mint", "After"], f"states entered were {entered!r}"
        out = json.loads(desc["output"])
        assert set(out) == set(_FIELDS), f"output keys were {sorted(out)!r}"
        bad = {k: v for k, v in out.items() if not (isinstance(v, str) and _V4.match(v))}
        assert not bad, f"fields that are not a v4 UUID: {bad!r}"
        outputs.append(out)

    values = [v for out in outputs for v in out.values()]
    assert len(set(values)) == len(values), (
        f"{len(values)} UUID evaluations over two runs gave {len(set(values))} distinct values"
    )

    _retire(ctx, sfn, machines)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
