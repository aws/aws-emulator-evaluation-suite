"""map-iteration-reference-path-conflict-escapes-map-catchers."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-iteration-reference-path-conflict-escapes-map-catchers"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_MISMATCH = "States.ResultPathMatchFailure"
_CONFLICT = "States.ReferencePathConflict"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _raises_unless_absent(undo, *absent: str):
    """Cleanup that is quiet only on the resource's own not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _states_role(ctx) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-map-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "map-catch"}])["Role"]["Arn"]
    ctx.on_cleanup(_raises_unless_absent(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _work_one_item(ctx, sfn, activity: str, result: dict) -> dict:
    """Act as the activity worker for one iteration, answering it with ``result``."""
    limit = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 60))
    while time.monotonic() < limit:
        got = sfn.get_activity_task(activityArn=activity, workerName="map-item-worker")
        if got.get("taskToken"):
            sfn.send_task_success(taskToken=got["taskToken"], output=json.dumps(result))
            return json.loads(got["input"])
    raise AssertionError("the Map iteration's activity task was never handed out")


def _run_to_end(ctx, sfn, machine: str, activity: str, body: dict) -> tuple[dict, list, dict]:
    """Start an execution, serve its one iteration, poll it to a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(body))["executionArn"]

    def stop(a=arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(stop)
    served = _work_one_item(ctx, sfn, activity, {"grade": "ok"})
    limit = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > limit:
            raise AssertionError("execution still RUNNING at its deadline")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return desc, [e for page in pages for e in page["events"]], served


def _entered(events: list) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in events
            if e["type"].endswith("StateEntered")]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task result whose ResultPath cannot be merged into a non-object Map item fails the
    execution with States.ReferencePathConflict, past Map catchers naming it, the ResultPath
    mismatch and States.ALL; an object item takes the result at that path and the Map completes.
    """
    sfn = ctx.client("stepfunctions")
    role = _states_role(ctx)
    activity = sfn.create_activity(name=ctx.unique_name("sim2real-act-map-"),
                                   tags=[{"key": "sim2real", "value": "map-catch"}])["activityArn"]
    ctx.on_cleanup(_raises_unless_absent(lambda: sfn.delete_activity(activityArn=activity),
                                         "ActivityDoesNotExist"))
    definition = {
        "StartAt": "PerItem",
        "States": {
            "PerItem": {
                "Type": "Map",
                "ItemsPath": "$.items",
                "MaxConcurrency": 1,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Grade",
                    "States": {"Grade": {"Type": "Task", "Resource": activity,
                                         "TimeoutSeconds": 300, "ResultPath": "$.note",
                                         "End": True}},
                },
                "ResultPath": "$.mapped",
                "Catch": [
                    {"ErrorEquals": ["States.Timeout"], "Next": "WrongCatcher"},
                    {"ErrorEquals": [_MISMATCH], "Next": "Recovered"},
                    {"ErrorEquals": [_CONFLICT], "Next": "Recovered"},
                    {"ErrorEquals": ["States.ALL"], "Next": "Recovered"},
                ],
                "Next": "Finished",
            },
            "Finished": {"Type": "Pass", "End": True},
            "Recovered": {"Type": "Pass", "End": True},
            "WrongCatcher": {"Type": "Fail", "Error": "WrongCatcher"},
        },
    }
    name = ctx.unique_name("sim2real-sm-map-")
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role,
                tags=[{"key": "sim2real", "value": "map-catch"}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_raises_unless_absent(
        lambda: sfn.delete_state_machine(stateMachineArn=machine), "StateMachineDoesNotExist"))

    clean = {"items": [{"sku": "a"}]}
    desc, events, served = _run_to_end(ctx, sfn, machine, activity, clean)
    assert served == {"sku": "a"}, f"the iteration's task received {served!r}"
    assert desc["status"] == "SUCCEEDED", f"object items ended {desc['status']!r}"
    out = json.loads(desc["output"])
    assert out["mapped"] == [{"sku": "a", "note": {"grade": "ok"}}], (
        f"object items mapped to {out['mapped']!r}"
    )
    assert "Finished" in _entered(events) and "Recovered" not in _entered(events), (
        f"object items visited {_entered(events)!r}"
    )

    broken = {"items": [42]}
    desc, events, served = _run_to_end(ctx, sfn, machine, activity, broken)
    assert served == 42, f"the iteration's task received {served!r}"
    assert (desc["status"], desc.get("error")) == ("FAILED", _CONFLICT), (
        f"merging a Task result into a non-object item ended {desc['status']!r} "
        f"with error {desc.get('error')!r}"
    )
    visited = _entered(events)
    assert "Recovered" not in visited and "WrongCatcher" not in visited, (
        f"a catcher handled the conflict: {visited!r}"
    )
    assert "Finished" not in visited and "output" not in desc, (
        f"the failed Map still produced output: visited {visited!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
