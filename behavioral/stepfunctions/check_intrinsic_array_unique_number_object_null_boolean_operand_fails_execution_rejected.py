"""intrinsic-array-unique-number-object-null-boolean-operand-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-unique-number-object-null-boolean-operand-fails-execution-rejected"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_EXPR = "States.ArrayUnique($.bag)"
_NOT_ARRAYS = {
    "integer": 3,
    "decimal": 1.5,
    "object": {"k": [1, 1]},
    "null": None,
    "boolean": False,
}


def _bounded(ctx, cap_s: float) -> float:
    """A wait length of at most ``cap_s`` that still leaves the runner time to clean up."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _guarded(action, *absent_codes: str):
    """A cleanup that tolerates only the resource's own not-found codes and raises on the rest."""

    def perform() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return perform


def _remove_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine; done once it no longer describes, or describes DELETING and idle."""
    sfn.delete_state_machine(stateMachineArn=arn)
    until = time.monotonic() + _bounded(ctx, 120.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            running = sfn.list_executions(stateMachineArn=arn,
                                          statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and not running:
            return
        if time.monotonic() > until:
            raise AssertionError(f"the machine still reads {status!r} with {len(running)} running")
        time.sleep(2)


def _settle(ctx, sfn, machine: str, bag) -> tuple[dict, list]:
    """Start an execution whose $.bag is ``bag``; return its final description and events."""
    arn = sfn.start_execution(stateMachineArn=machine, name=ctx.unique_name("u-"),
                              input=json.dumps({"bag": bag}))["executionArn"]
    until = time.monotonic() + _bounded(ctx, 120.0)
    while True:
        info = sfn.describe_execution(executionArn=arn)
        if info["status"] != "RUNNING":
            break
        if time.monotonic() > until:
            raise AssertionError(f"the execution over {bag!r} never left RUNNING")
        time.sleep(1)
    history = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=arn):
        history.extend(page["events"])
    return info, history


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayUnique given a number, an object, null or a boolean instead of an array fails
    the execution with States.Runtime in its state, while an array in the same field is deduplicated.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    policy = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})
    role = ctx.unique_name("sim2real-sfn-uniq-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=policy,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    definition = json.dumps({"StartAt": "Dedupe", "States": {
        "Dedupe": {"Type": "Pass", "Parameters": {"distinct.$": _EXPR}, "Next": "Finish"},
        "Finish": {"Type": "Pass", "End": True}}})
    machine_name = ctx.unique_name("sim2real-sfn-uniq-")
    for attempt in range(8):
        try:
            machine = sfn.create_state_machine(
                name=machine_name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            # The role's trust can lag its creation; nothing else is retried.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_guarded(lambda: _remove_machine(ctx, sfn, machine),
                            "StateMachineDoesNotExist"))

    info, _ = _settle(ctx, sfn, machine, ["p", "q", "p", "p"])
    assert info["status"] == "SUCCEEDED", (
        f"deduplicating an array must succeed, got {info['status']!r} {info.get('cause')!r}")
    kept = json.loads(info["output"])["distinct"]
    assert sorted(kept) == ["p", "q"], f"ArrayUnique(['p','q','p','p']) kept {kept!r}"

    for label, bag in _NOT_ARRAYS.items():
        info, history = _settle(ctx, sfn, machine, bag)
        seen = [(e["id"], e["stateEnteredEventDetails"]["name"]) for e in history
                if e["type"] == "PassStateEntered"]
        assert [s for _, s in seen] == ["Dedupe"], f"{label}: entered {seen!r}"
        actual = (info["status"], info.get("error"))
        assert actual == ("FAILED", "States.Runtime"), (
            f"{label} operand: expected FAILED with States.Runtime, got {actual!r}")
        cause = info.get("cause") or ""
        for part in ("'Dedupe'", _EXPR, "Invalid arguments in States.ArrayUnique"):
            assert part in cause, f"{label} operand: the failure cause lacks {part!r}: {cause!r}"
        assert "output" not in info, f"{label} operand: failed run returned {info['output']!r}"
        assert history[-1]["type"] == "ExecutionFailed", (
            f"{label} operand: history ended in {history[-1]['type']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
