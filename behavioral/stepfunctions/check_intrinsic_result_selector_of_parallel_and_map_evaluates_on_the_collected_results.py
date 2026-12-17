"""intrinsic-result-selector-of-parallel-and-map-evaluates-on-the-collected-results."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-result-selector-of-parallel-and-map-evaluates-on-the-collected-results"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_PARALLEL_SELECTOR = {
    "branches.$": "States.ArrayLength($)",
    "second.$": "States.ArrayGetItem($, 1)",
    "firstText.$": "States.JsonToString($[0])",
}
_MAP_SELECTOR = {
    "count.$": "States.ArrayLength($)",
    "distinct.$": "States.ArrayLength(States.ArrayUnique($))",
    "hasTwo.$": "States.ArrayContains($, 2)",
}


def _window(ctx, ceiling: float) -> float:
    """A wait bound inside the runner's remaining time, never below 10 s."""
    left = ctx.time_left()
    return ceiling if left is None else max(10.0, min(ceiling, left - 20.0))


def _describable(sfn, arn: str) -> bool:
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return False
        raise
    return True


def _delete_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll DescribeStateMachine until it is gone."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + _window(ctx, 240.0)
    while _describable(sfn, arn):
        if time.monotonic() > deadline:
            raise AssertionError("selector machine still describes after its delete")
        time.sleep(2)


def _delete_role(iam, sfn, role: str, machines: list) -> None:
    """Remove the role only after every machine that was created with it is gone."""
    users = [m for m in machines if _describable(sfn, m)]
    if users:
        raise AssertionError(f"role left in place: {len(users)} machine(s) still use it")
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _machine(ctx, sfn) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-rsel-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda: _delete_role(iam, sfn, role, machines))

    definition = {
        "StartAt": "Fan",
        "States": {
            "Fan": {
                "Type": "Parallel",
                "Branches": [
                    {"StartAt": "Left", "States": {
                        "Left": {"Type": "Pass", "Parameters": {"side": "left", "n.$": "$.seed"},
                                 "End": True}}},
                    {"StartAt": "Right", "States": {
                        "Right": {"Type": "Pass", "Parameters": {"side": "right"}, "End": True}}},
                ],
                "ResultSelector": _PARALLEL_SELECTOR,
                "ResultPath": "$.parallel",
                "Next": "Each",
            },
            "Each": {
                "Type": "Map",
                "ItemsPath": "$.items",
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Echo",
                    "States": {"Echo": {"Type": "Pass", "End": True}},
                },
                "ResultSelector": _MAP_SELECTOR,
                "ResultPath": "$.map",
                "End": True,
            },
        },
    }
    name = ctx.unique_name("sim2real-sfn-rsel-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition), type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role becomes assumable by the service only once IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))
    machines.append(arn)
    ctx.on_cleanup(lambda a=arn: _delete_machine(ctx, sfn, a))
    return arn


def _complete(ctx, sfn, arn: str, payload: dict) -> dict:
    """Start an execution and describe it until it is no longer RUNNING."""
    ex = sfn.start_execution(stateMachineArn=arn, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + _window(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=ex)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution for {payload!r} still RUNNING at its deadline")
        time.sleep(1)


def _exit_outputs(sfn, execution_arn: str, event_type: str) -> list:
    """Outputs the history records for each event of ``event_type``."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [json.loads(e["stateExitedEventDetails"]["output"])
            for page in pages for e in page["events"] if e["type"] == event_type]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Intrinsics in a Parallel or Map ResultSelector run on the array of branch or iteration results,
    in branch order, and only the selected fields reach ResultPath.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    arn = _machine(ctx, sfn)
    cases = [
        ({"seed": 5, "items": [3, 1, 3, 2]},
         {"branches": 2, "second": {"side": "right"}, "firstText": '{"side":"left","n":5}'},
         {"count": 4, "distinct": 3, "hasTwo": True}),
        ({"seed": "s", "items": []},
         {"branches": 2, "second": {"side": "right"}, "firstText": '{"side":"left","n":"s"}'},
         {"count": 0, "distinct": 0, "hasTwo": False}),
    ]
    for payload, parallel, mapped in cases:
        desc = _complete(ctx, sfn, arn, payload)
        assert desc["status"] == "SUCCEEDED", (
            f"selector run ended {desc['status']!r} error={desc.get('error')!r} "
            f"cause={desc.get('cause')!r}"
        )
        got = json.loads(desc["output"])
        want = dict(payload, parallel=parallel, map=mapped)
        assert got == want, f"for input {payload!r} expected {want!r}, got {got!r}"
        par_exits = _exit_outputs(sfn, desc["executionArn"], "ParallelStateExited")
        assert par_exits == [dict(payload, parallel=parallel)], (
            f"ParallelStateExited outputs {par_exits!r}, expected only the selected fields"
        )
        map_exits = _exit_outputs(sfn, desc["executionArn"], "MapStateExited")
        assert map_exits == [want], f"MapStateExited outputs {map_exits!r}, expected [{want!r}]"
    # The delete outlasts the teardown budget, so it is awaited while the role still exists.
    _delete_machine(ctx, sfn, arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
