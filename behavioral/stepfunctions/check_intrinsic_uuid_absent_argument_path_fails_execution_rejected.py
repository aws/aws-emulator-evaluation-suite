"""intrinsic-uuid-absent-argument-path-fails-execution-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-uuid-absent-argument-path-fails-execution-rejected"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_CALL = "States.UUID($.tag)"
_V4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def _span(ctx, upper: float) -> float:
    left = ctx.time_left()
    return upper if left is None else max(5.0, min(upper, left - 30.0))


def _safe(step, *not_there: str):
    """Teardown wrapper: a not-found answer means already gone, every other error is raised."""

    def wrapped() -> None:
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_there:
                raise

    return wrapped


def _delete_machine(ctx, sfn, arn: str) -> None:
    sfn.delete_state_machine(stateMachineArn=arn)
    end = time.monotonic() + _span(ctx, 120.0)
    while True:
        try:
            phase = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            active = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if phase == "DELETING" and not active:
            return
        if time.monotonic() > end:
            raise AssertionError(f"machine reads {phase!r} with {len(active)} running after delete")
        time.sleep(2)


def _outcome(ctx, sfn, machine: str, raw: str) -> tuple[dict, list]:
    """Execute once with input text ``raw``; the terminal description and the history events."""
    ex = sfn.start_execution(stateMachineArn=machine, name=ctx.unique_name("id-"),
                             input=raw)["executionArn"]
    end = time.monotonic() + _span(ctx, 120.0)
    while (desc := sfn.describe_execution(executionArn=ex))["status"] == "RUNNING":
        if time.monotonic() > end:
            raise AssertionError(f"execution with input {raw!r} stayed RUNNING")
        time.sleep(1)
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=ex):
        events += page["events"]
    return desc, events


def _minted(desc: dict, label: str) -> str:
    """The v4 UUID a succeeded run put in $.id."""
    assert desc["status"] == "SUCCEEDED", (
        f"{label}: expected SUCCEEDED, got {desc['status']!r} {desc.get('cause')!r}")
    value = json.loads(desc["output"]).get("id")
    assert isinstance(value, str) and _V4.match(value), f"{label}: not a v4 UUID: {value!r}"
    return value


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.UUID ignores the value of an argument but still resolves its path: when the input
    lacks that path the run fails with States.Runtime, and with the path present it mints a UUID.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-uuidarg-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_safe(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    definition = json.dumps({"StartAt": "Mint", "States": {
        "Mint": {"Type": "Pass", "Parameters": {"id.$": _CALL}, "Next": "Last"},
        "Last": {"Type": "Pass", "End": True}}})
    name = ctx.unique_name("sim2real-sfn-uuidarg-")
    for attempt in range(8):
        try:
            machine = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            # Trust on a role created a moment ago may not be visible to the service yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_safe(lambda: _delete_machine(ctx, sfn, machine), "StateMachineDoesNotExist"))

    held_input = json.dumps({"tag": "seed-value"})
    first, _ = _outcome(ctx, sfn, machine, held_input)
    first_id = _minted(first, "path present")
    assert first_id != "seed-value", "States.UUID returned its argument instead of a UUID"

    lacking = json.dumps({"label": "seed-value"})
    desc, events = _outcome(ctx, sfn, machine, lacking)
    entered = [(e["id"], e["stateEnteredEventDetails"]["name"]) for e in events
               if e["type"] == "PassStateEntered"]
    assert [n for _, n in entered] == ["Mint"], f"states entered were {entered!r}"
    got = (desc["status"], desc.get("error"))
    assert got == ("FAILED", "States.Runtime"), (
        f"an absent argument path must fail with States.Runtime, got {got!r}")
    cause = desc.get("cause") or ""
    for part in ("'Mint'", "'$.tag'", "could not be found"):
        assert part in cause, f"the failure cause lacks {part!r}: {cause!r}"
    assert desc.get("output") is None, f"the failed run carried output {desc.get('output')!r}"
    assert [e["type"] for e in events][-1] == "ExecutionFailed", (
        f"the history ended in {events[-1]['type']!r}, not ExecutionFailed")
    assert not [e for e in events if e["type"] == "PassStateExited"], (
        "the Mint state exited although its intrinsic failed")

    second, _ = _outcome(ctx, sfn, machine, held_input)
    second_id = _minted(second, "path present again")
    assert second_id != first_id, f"two runs minted the same UUID {first_id!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
