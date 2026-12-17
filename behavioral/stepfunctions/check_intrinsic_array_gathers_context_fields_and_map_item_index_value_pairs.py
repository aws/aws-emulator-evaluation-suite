"""intrinsic-array-gathers-context-fields-and-map-item-index-value-pairs."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-gathers-context-fields-and-map-item-index-value-pairs"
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
    name = ctx.unique_name("sim2real-sfn-arr-")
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.Array takes context-object paths as operands: it gathers the execution, machine and
    state names and a field of the execution input, and in a Map ItemSelector it pairs each
    item's zero-based index with its value, in input order.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-itemselector.html
    """
    sfn = ctx.client("stepfunctions")
    holders: list = []
    machine_name = ctx.unique_name("sim2real-sfn-arr-")
    definition = {
        "StartAt": "Gather",
        "States": {
            "Gather": {
                "Type": "Pass",
                "Parameters": {
                    "names.$": "States.Array($$.Execution.Name, $$.StateMachine.Name, $$.State.Name)",
                    "label.$": "States.Array($$.Execution.Input.label)",
                    "items.$": "$.items",
                },
                "Next": "Pair",
            },
            "Pair": {
                "Type": "Map",
                "ItemsPath": "$.items",
                "MaxConcurrency": 1,
                "ItemSelector": {"pair.$": "States.Array($$.Map.Item.Index, $$.Map.Item.Value)"},
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Unwrap",
                    "States": {"Unwrap": {"Type": "Pass", "OutputPath": "$.pair", "End": True}},
                },
                "ResultPath": "$.pairs",
                "End": True,
            },
        },
    }
    machine_arn = _machine(ctx, sfn, machine_name, definition, _assumable_role(ctx, holders), holders)

    run_name = ctx.unique_name("run-")
    items = ["north", {"k": 1, "v": [True]}, None, 4.5]
    desc = _finish(ctx, sfn, machine_arn, run_name, {"label": "ñandú-7", "items": items})
    assert desc["status"] == "SUCCEEDED", (
        f"the execution ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    assert out.get("names") == [run_name, machine_name, "Gather"], (
        f"States.Array over $$.Execution.Name, $$.StateMachine.Name and $$.State.Name gave "
        f"{out.get('names')!r}; expected the run's name, the machine's name and 'Gather'"
    )
    assert out.get("label") == ["ñandú-7"], (
        f"States.Array($$.Execution.Input.label) gave {out.get('label')!r}, expected ['ñandú-7']"
    )
    want_pairs = [[i, v] for i, v in enumerate(items)]
    assert out.get("pairs") == want_pairs, (
        f"the Map's index/value pairs were {out.get('pairs')!r}, expected {want_pairs!r}"
    )

    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(
            executionArn=desc["executionArn"]):
        events.extend(page["events"])
    done = [e for e in events if e["type"] == "MapIterationSucceeded"]
    assert len(done) == len(items), (
        f"the history holds {len(done)} MapIterationSucceeded events, expected {len(items)}"
    )
    gathered = [json.loads(e["stateExitedEventDetails"]["output"]) for e in events
                if e["type"] == "PassStateExited"
                and e["stateExitedEventDetails"]["name"] == "Gather"]
    assert len(gathered) == 1 and gathered[0]["names"][2] == "Gather", (
        f"the Gather state's recorded output was {gathered!r}"
    )

    _retire_machine(ctx, sfn, machine_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
