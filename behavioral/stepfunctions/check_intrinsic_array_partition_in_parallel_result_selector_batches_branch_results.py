"""intrinsic-array-partition-in-parallel-result-selector-batches-branch-results."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-partition-in-parallel-result-selector-batches-branch-results"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_TAG = {"Key": "sim2real", "Value": CHECK}


def _seconds_left(ctx, fallback: float) -> float:
    """What remains of the runner's budget for this wait, keeping a small margin."""
    left = ctx.time_left()
    return fallback if left is None else max(5.0, min(fallback, left - 5.0))


def _forgiving(call, *gone: str):
    """Run ``call`` in cleanup; only the codes in ``gone`` mean the resource is already deleted."""
    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return undo


def _assumable_role(ctx, holders: list) -> str:
    """A role only Step Functions may assume; its states call no service.

    Its teardown deletes it only once every machine in ``holders`` reads as gone.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-part-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_forgiving(lambda: _drop_role(ctx, iam, name, holders), "NoSuchEntity"))
    return arn


def _gone(sfn, arn: str) -> bool:
    """True once DescribeStateMachine no longer finds ``arn``."""
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return True
        raise
    return False


def _drop_role(ctx, iam, name: str, holders: list) -> None:
    """Delete the role after every machine made with it is gone; raise rather than delete early."""
    sfn = ctx.client("stepfunctions")
    stop_at = time.monotonic() + _seconds_left(ctx, 240.0)
    while not all(_gone(sfn, arn) for arn in holders):
        if time.monotonic() > stop_at:
            raise AssertionError("role kept: a state machine made with it is still deleting")
        time.sleep(2)
    iam.delete_role(RoleName=name)


def _retire_machine(ctx, sfn, arn: str) -> None:
    """Stop any open execution, delete the machine, and poll until it reads as missing."""
    for page in sfn.get_paginator("list_executions").paginate(
            stateMachineArn=arn, statusFilter="RUNNING"):
        for ex in page["executions"]:
            sfn.stop_execution(executionArn=ex["executionArn"])
    sfn.delete_state_machine(stateMachineArn=arn)
    stop_at = time.monotonic() + _seconds_left(ctx, 240.0)
    while not _gone(sfn, arn):
        if time.monotonic() > stop_at:
            raise AssertionError("the state machine still describes after its deletion")
        time.sleep(2)


def _machine(ctx, sfn, name: str, definition: dict, role_arn: str, holders: list) -> str:
    """Create the machine, retrying while IAM has not yet made the new role assumable."""
    pause = 2.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
            continue
        holders.append(arn)
        ctx.on_cleanup(_forgiving(lambda a=arn: _retire_machine(ctx, sfn, a),
                                  "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("CreateStateMachine never accepted the new role")


def _finish(ctx, sfn, machine_arn: str, run_name: str, payload: dict) -> dict:
    """Start one named execution and poll DescribeExecution until it reaches a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine_arn, name=run_name,
                              input=json.dumps(payload))["executionArn"]
    stop_at = time.monotonic() + _seconds_left(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > stop_at:
            raise AssertionError(f"the execution stayed {desc['status']!r} past its wait")
        time.sleep(1)


def _history(sfn, execution_arn: str) -> list:
    """Every event of one execution, across pages."""
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn):
        events.extend(page["events"])
    return events


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.ArrayPartition in a Parallel ResultSelector chunks the branch results, in branch
    order, into pairs with a shorter last chunk, and a Map over those chunks sees each one whole.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-parallel.html
    """
    sfn = ctx.client("stepfunctions")
    holders: list = []
    branches = [
        {"StartAt": f"Slot{i}", "States": {f"Slot{i}": {
            "Type": "Pass", "Parameters": {"slot": i, "tag.$": "$.tag"}, "End": True}}}
        for i in range(5)
    ]
    definition = {
        "StartAt": "FanOut",
        "States": {
            "FanOut": {
                "Type": "Parallel",
                "Branches": branches,
                "ResultSelector": {
                    "chunks.$": "States.ArrayPartition($, 2)",
                    "total.$": "States.ArrayLength($)",
                },
                "ResultPath": "$.batched",
                "Next": "PerChunk",
            },
            "PerChunk": {
                "Type": "Map",
                "ItemsPath": "$.batched.chunks",
                "MaxConcurrency": 1,
                "ItemSelector": {
                    "size.$": "States.ArrayLength($$.Map.Item.Value)",
                    "lead.$": "States.ArrayGetItem($$.Map.Item.Value, 0)",
                },
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Keep",
                    "States": {"Keep": {"Type": "Pass", "End": True}},
                },
                "ResultPath": "$.perChunk",
                "End": True,
            },
        },
    }
    machine_arn = _machine(ctx, sfn, ctx.unique_name("sim2real-sfn-part-"), definition,
                           _assumable_role(ctx, holders), holders)

    tag = ctx.unique_name("batch-")
    desc = _finish(ctx, sfn, machine_arn, ctx.unique_name("run-"), {"tag": tag, "keep": [1, "x"]})
    assert desc["status"] == "SUCCEEDED", (
        f"the execution ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    slots = [{"slot": i, "tag": tag} for i in range(5)]
    want = {
        "tag": tag,
        "keep": [1, "x"],
        "batched": {"chunks": [slots[0:2], slots[2:4], slots[4:5]], "total": 5},
        "perChunk": [{"size": 2, "lead": slots[0]}, {"size": 2, "lead": slots[2]},
                     {"size": 1, "lead": slots[4]}],
    }
    assert out == want, f"execution output\nexpected: {want!r}\ngot     : {out!r}"

    events = _history(sfn, desc["executionArn"])
    exits = [e["stateExitedEventDetails"] for e in events if e["type"] == "ParallelStateExited"]
    assert len(exits) == 1 and json.loads(exits[0]["output"])["batched"] == want["batched"], (
        f"the Parallel state's recorded exit was {exits!r}"
    )
    iterations = [e for e in events if e["type"] == "MapIterationSucceeded"]
    assert len(iterations) == 3, (
        f"the Map ran {len(iterations)} successful iterations, expected one per chunk (3)"
    )

    _retire_machine(ctx, sfn, machine_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
