"""failing-parallel-branch-records-map-state-aborted-for-its-sibling-map."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "failing-parallel-branch-records-map-state-aborted-for-its-sibling-map"
GROUP = "map"
SERVICES = ["stepfunctions"]

_BRANCH_ERROR = "Branch.Broken"
_BRANCH_CAUSE = "the sibling branch gave up"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-mab-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _retire(sfn, arn: str, budget_s: float = 50) -> None:
    """DeleteStateMachine and poll until it stops describing, before the role is removed."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still described {budget_s} s after its delete")
        time.sleep(2)


def _definition() -> dict:
    """A Parallel state: one branch maps items through a Wait, the other may fail on demand."""
    each_item = {
        "Type": "Map",
        "ItemsPath": "$.items",
        "ItemProcessor": {
            "ProcessorConfig": {"Mode": "INLINE"},
            "StartAt": "Linger",
            "States": {"Linger": {"Type": "Wait", "SecondsPath": "$.pause", "End": True}},
        },
        "End": True,
    }
    gate = {
        "Type": "Choice",
        "Choices": [{"Variable": "$.broken", "BooleanEquals": True, "Next": "Settle"}],
        "Default": "Clear",
    }
    return {
        "StartAt": "Both",
        "States": {
            "Both": {
                "Type": "Parallel",
                "Branches": [
                    {"StartAt": "EachItem", "States": {"EachItem": each_item}},
                    {
                        "StartAt": "Gate",
                        "States": {
                            "Gate": gate,
                            # Lets both iterations reach their Wait before the branch fails.
                            "Settle": {"Type": "Wait", "Seconds": 3, "Next": "Break"},
                            "Break": {"Type": "Fail", "Error": _BRANCH_ERROR, "Cause": _BRANCH_CAUSE},
                            "Clear": {"Type": "Succeed"},
                        },
                    },
                ],
                "End": True,
            }
        },
    }


def _build(ctx, sfn, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-sfn-mab-")
    # Bounded retry while the just-created role becomes assumable.
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(_definition()),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _retire(sfn, arn))
    return arn


def _finish(ctx, sfn, machine_arn: str, broken: bool, pause_s: int) -> tuple[str, dict]:
    doc = {"broken": broken, "items": [{"pause": pause_s}, {"pause": pause_s}]}
    arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(doc))["executionArn"]
    ctx.on_cleanup(
        _teardown(lambda: sfn.stop_execution(executionArn=arn), "ExecutionDoesNotExist")
    )
    deadline = time.monotonic() + 60
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution broken={broken!r} still RUNNING after 60 s")
        time.sleep(1)


def _history_types(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event["type"] for page in pages for event in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """When one Parallel branch fails while its sibling branch's Map is still iterating, the Map is
    cut short and the history records MapStateAborted for it, and the execution fails with the
    branch's error; with no branch failing the Map records MapStateSucceeded and no abort.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-parallel.html
    """
    sfn = ctx.client("stepfunctions")
    machine_arn = _build(ctx, sfn, _execution_role(ctx))

    clear_arn, clear = _finish(ctx, sfn, machine_arn, broken=False, pause_s=0)
    assert clear["status"] == "SUCCEEDED", (
        f"the run with no failing branch ended {clear['status']!r} {clear.get('error')!r} "
        f"{clear.get('cause')!r}, expected SUCCEEDED"
    )
    clear_types = _history_types(sfn, clear_arn)
    assert "MapStateSucceeded" in clear_types and "MapStateAborted" not in clear_types, (
        f"a Map left to finish should record MapStateSucceeded and no MapStateAborted: {clear_types!r}"
    )

    broken_arn, broken = _finish(ctx, sfn, machine_arn, broken=True, pause_s=300)
    got = (broken["status"], broken.get("error"), broken.get("cause"))
    assert got == ("FAILED", _BRANCH_ERROR, _BRANCH_CAUSE), (
        f"the run with a failing branch described as {got!r}, expected FAILED with its error"
    )
    types = _history_types(sfn, broken_arn)
    assert types.count("MapStateAborted") == 1, (
        f"the cut-short Map should record exactly one MapStateAborted: {types!r}"
    )
    assert "MapStateSucceeded" not in types and "MapStateExited" not in types, (
        f"an aborted Map must neither succeed nor exit: {types!r}"
    )
    assert (types.count("MapIterationAborted"), types.count("WaitStateAborted")) == (2, 2), (
        f"both waiting iterations should be aborted along with their Wait: {types!r}"
    )
    # The one Wait that exits is the failing branch's own settle.
    assert types.count("WaitStateExited") == 1 and "MapIterationSucceeded" not in types, (
        f"no Map iteration may finish once the Map is aborted: {types!r}"
    )
    order = [types.index(t) for t in ("FailStateEntered", "MapStateAborted", "ParallelStateFailed")]
    assert order == sorted(order) and types[-1] == "ExecutionFailed", (
        f"expected FailStateEntered, then MapStateAborted, then ParallelStateFailed, ending "
        f"ExecutionFailed: {types!r}"
    )

    _retire(sfn, machine_arn, budget_s=240)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
