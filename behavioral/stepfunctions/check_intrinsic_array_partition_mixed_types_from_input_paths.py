"""intrinsic-array-partition-mixed-types-from-input-paths."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-partition-mixed-types-from-input-paths"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, reserve: float) -> float:
    left = ctx.time_left()
    return 90.0 if left is None else max(10.0, left - reserve)


def _await_gone(ctx, sfn, arns: list, reserve: float = 5.0) -> None:
    """Wait until every deleted machine is gone, so the role they use outlives them."""
    deadline = time.monotonic() + _wait_s(ctx, reserve)
    pending = list(arns)
    while pending:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
                still.append(arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
        pending = still
        if pending and time.monotonic() > deadline:
            raise AssertionError(f"{len(pending)} state machine(s) still present after delete")
        if pending:
            time.sleep(1)


def _machine(ctx, sfn, role_arn: str, expression: str, created: list) -> str:
    """A one-Pass-state machine whose only parameter is ``expression``."""
    definition = {
        "StartAt": "Split",
        "States": {"Split": {"Type": "Pass", "Parameters": {"chunks.$": expression}, "End": True}},
    }
    name = ctx.unique_name("sim2real-chunks-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by the service until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    created.append(arn)
    return arn


def _finish(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    run_arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))[
        "executionArn"]
    deadline = time.monotonic() + _wait_s(ctx, 40.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution never left RUNNING: {desc['status']!r}")
        time.sleep(1)


def _event_types(sfn, run_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return [e["type"] for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.ArrayPartition splits an array read from the input into chunks of the size read from
    the input, keeping element order and values of every JSON type, with any remainder last.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-chunks-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    created: list = []
    ctx.on_cleanup(lambda: _await_gone(ctx, sfn, created))

    machine = _machine(ctx, sfn, role_arn, "States.ArrayPartition($.items, $.size)", created)

    inputs = [
        ([{"sku": "a-1", "qty": 3}, "loose", None, True, 2.5, [7, 8]], 2),
        (list(range(1, 10)), 4),
        (["x", "y", "z"], 3),
    ]
    for items, size in inputs:
        desc = _finish(ctx, sfn, machine, {"items": items, "size": size})
        assert desc["status"] == "SUCCEEDED", (
            f"partitioning {len(items)} items by {size} must succeed, got {desc['status']!r} "
            f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
        )
        want = [items[i:i + size] for i in range(0, len(items), size)]
        got = json.loads(desc["output"])
        # Serialised comparison keeps JSON types apart: true is not 1 and 3 is not 3.0.
        assert json.dumps(got, sort_keys=True) == json.dumps({"chunks": want}, sort_keys=True), (
            f"partitioning {items!r} by {size} must give {want!r}, got {got!r}"
        )

        types = _event_types(sfn, desc["executionArn"])
        assert types.count("PassStateExited") == 1 and types[-1] == "ExecutionSucceeded", (
            f"the Pass state must exit once and the run succeed; history was {types!r}"
        )
    for arn in created:
        sfn.delete_state_machine(stateMachineArn=arn)
    _await_gone(ctx, sfn, created, reserve=30.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
