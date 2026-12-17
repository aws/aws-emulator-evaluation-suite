"""map-run-failure-aborts-children-still-running."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-run-failure-aborts-children-still-running"
GROUP = "distributed-map"
SERVICES = ["stepfunctions"]

_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_THRESHOLD = "States.ExceedToleratedFailureThreshold"
_ITEMS = [{"lane": "gate", "slot": 0}, {"lane": "park", "slot": 1}, {"lane": "park", "slot": 2}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s: float) -> float:
    """``cap_s`` seconds, cut to the runner's remaining time less a margin for teardown."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming ``what`` and the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _definition(activity_arn: str) -> dict:
    """A Distributed Map over three items: one child waits on an activity, two park in a Wait."""
    return {
        "StartAt": "Spread",
        "States": {
            "Spread": {
                "Type": "Map",
                "ItemsPath": "$.items",
                "MaxConcurrency": 3,
                "ToleratedFailureCount": 0,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                    "StartAt": "Lane",
                    "States": {
                        "Lane": {
                            "Type": "Choice",
                            "Choices": [
                                {"Variable": "$.lane", "StringEquals": "gate", "Next": "Gate"}
                            ],
                            "Default": "Park",
                        },
                        "Gate": {
                            "Type": "Task", "Resource": activity_arn,
                            "TimeoutSeconds": 600, "End": True,
                        },
                        "Park": {"Type": "Wait", "Seconds": 600, "End": True},
                    },
                },
                "End": True,
            }
        },
    }


def _role(ctx, iam, partition: str, machine: str) -> str:
    """A role Step Functions assumes to start, read and stop this machine's child executions."""
    name = ctx.unique_name("sim2real-mrabort-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    base = f"arn:{partition}:states:{ctx.region}:{ctx.account}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution",
             "Resource": f"{base}:stateMachine:{machine}"},
            {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
             "Resource": f"{base}:execution:{machine}/*"},
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]

    def drop() -> None:
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="children")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="children", PolicyDocument=json.dumps(policy))
    return arn


def _create_machine(sfn, name: str, definition: dict, role_arn: str) -> str:
    """CreateStateMachine, retried with backoff while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": name}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _delete_machine(sfn, arn: str) -> None:
    """Delete the machine and read until it is gone or marked DELETING."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine still ACTIVE 60s after DeleteStateMachine")


def _stop_and_settle(sfn, execution_arn: str) -> None:
    """Stop the parent if it still runs, then wait for it and each of its Map Runs to end."""
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn)
    deadline = time.monotonic() + 50
    while time.monotonic() < deadline:
        runs = sfn.list_map_runs(executionArn=execution_arn)["mapRuns"]
        parent = sfn.describe_execution(executionArn=execution_arn)["status"]
        live = [r for r in runs
                if sfn.describe_map_run(mapRunArn=r["mapRunArn"])["status"] == "RUNNING"]
        if parent != "RUNNING" and not live:
            return
        time.sleep(2)
    raise AssertionError("parent execution or its Map Run still RUNNING 50s after StopExecution")


def _start_until_three_run(ctx, sfn, machine_arn: str):
    """Start the parent until three children run; return the parent and Map Run ARNs.

    Restart the parent if it ends early."""
    for attempt in range(5):
        exec_arn = sfn.start_execution(
            stateMachineArn=machine_arn, name=f"try-{attempt}",
            input=json.dumps({"items": _ITEMS}),
        )["executionArn"]
        ctx.on_cleanup(lambda e=exec_arn: _stop_and_settle(sfn, e))

        def read(e=exec_arn):
            status = sfn.describe_execution(executionArn=e)["status"]
            runs = sfn.list_map_runs(executionArn=e)["mapRuns"]
            counts = (sfn.describe_map_run(mapRunArn=runs[0]["mapRunArn"])["itemCounts"]
                      if runs else None)
            return status, runs, counts

        status, runs, counts = _poll(
            read, lambda v: v[0] != "RUNNING" or (v[2] is not None and v[2]["running"] == 3),
            "three children running", _budget(ctx, 120),
        )
        if status == "RUNNING":
            return exec_arn, runs[0]["mapRunArn"]
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the parent never held three running children; it ended {status!r}")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """When one child fails past a zero failure tolerance, the Map Run fails and Step Functions
    stops the children still running: they end ABORTED and count as aborted items.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-examine-map-run.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")
    machine = ctx.unique_name("sim2real-mrabort-sm-")
    activity = ctx.unique_name("sim2real-mrabort-act-")

    activity_arn = sfn.create_activity(
        name=activity, tags=[{"key": "sim2real", "value": activity}]
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))
    partition = activity_arn.split(":")[1]
    role_arn = _role(ctx, iam, partition, machine)
    machine_arn = _create_machine(sfn, machine, _definition(activity_arn), role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, machine_arn),
                             "StateMachineDoesNotExist"))

    parent_arn, map_run_arn = _start_until_three_run(ctx, sfn, machine_arn)

    task = worker.get_activity_task(activityArn=activity_arn, workerName="gatekeeper")
    assert task.get("taskToken"), f"the gate child's activity task was not handed out: {task!r}"
    assert json.loads(task["input"]) == _ITEMS[0], f"the activity received {task['input']!r}"
    sfn.send_task_failure(taskToken=task["taskToken"], error="GateRefused", cause="refused item")

    parent = _poll(lambda: sfn.describe_execution(executionArn=parent_arn),
                   lambda d: d["status"] in _TERMINAL, "parent terminal", _budget(ctx, 180))
    assert (parent["status"], parent.get("error")) == ("FAILED", _THRESHOLD), (
        f"parent ended {(parent['status'], parent.get('error'))!r}, "
        f"expected ('FAILED', {_THRESHOLD!r})"
    )

    final = _poll(lambda: sfn.describe_map_run(mapRunArn=map_run_arn),
                  lambda d: d["status"] != "RUNNING"
                  and d["itemCounts"]["failed"] + d["itemCounts"]["aborted"] == 3,
                  "Map Run settled", _budget(ctx, 180))
    assert final["status"] == "FAILED", f"the Map Run ended {final['status']!r}, expected FAILED"
    keys = ("total", "pending", "running", "succeeded", "failed", "timedOut", "aborted")
    items = {k: final["itemCounts"][k] for k in keys}
    want = {"total": 3, "pending": 0, "running": 0, "succeeded": 0, "failed": 1,
            "timedOut": 0, "aborted": 2}
    assert items == want, f"Map Run item counts {items!r}, expected {want!r}"
    runs = {k: final["executionCounts"][k] for k in keys}
    assert runs == want, f"Map Run execution counts {runs!r}, expected {want!r}"

    children = [c for page in sfn.get_paginator("list_executions").paginate(mapRunArn=map_run_arn)
                for c in page["executions"]]
    by_lane = {}
    for child in children:
        lane = json.loads(sfn.describe_execution(executionArn=child["executionArn"])["input"])
        by_lane.setdefault(lane["lane"], []).append(child["status"])
    assert {k: sorted(v) for k, v in by_lane.items()} == {
        "gate": ["FAILED"], "park": ["ABORTED", "ABORTED"]
    }, f"child statuses by lane were {by_lane!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
