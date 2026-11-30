"""map-run-counts-item-running-while-its-child-awaits-activity-worker."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-run-counts-item-running-while-its-child-awaits-activity-worker"
GROUP = "map-run"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _gone(fn, *codes: str):
    """Cleanup that runs ``fn`` and treats only the resource's own not-found codes as done."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to time left less ``reserve_s``, never under half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _wait_for(ctx, what: str, probe, limit_s: float = 240.0):
    """Poll ``probe`` until it returns a truthy value, within the check's remaining time."""
    budget = _budget_s(ctx, limit_s, 60.0)
    end = time.monotonic() + budget
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > end:
            if budget < limit_s:
                raise TimeoutError(
                    f"{what} not reached within {budget:.0f}s: the run budget ended first; "
                    "not graded"
                )
            raise AssertionError(f"{what} not reached within {budget:.0f}s")
        time.sleep(2)


def _drop_state_machine(sfn, arn: str) -> None:
    """Delete the state machine; wait until it is gone, or marked DELETING with nothing running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    end = time.monotonic() + 40
    while time.monotonic() < end:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        live = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not live:
            return
        time.sleep(2)
    raise AssertionError("state machine still has running executions 40s after its delete")


def _halt(sfn, arn: str) -> None:
    """Stop the execution if it still runs, then wait until it reports a terminal status."""
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        try:
            sfn.stop_execution(executionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
                raise
    end = time.monotonic() + 30
    while sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        if time.monotonic() > end:
            raise AssertionError("execution still RUNNING 30s after StopExecution")
        time.sleep(2)


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _create_machine(sfn, name: str, definition: dict, role_arn: str) -> str:
    """CreateStateMachine, retried while the new role is not yet assumable by the service."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _start_until_running(ctx, sfn, machine_arn: str, items: list, want: int):
    """Start the Map workflow until its Map Run counts ``want`` items running.

    A run that fails because the new role is not yet assumable is started again, a bounded number
    of times; any other outcome ends the wait.
    """
    for attempt in range(6):
        execution = sfn.start_execution(
            stateMachineArn=machine_arn, input=json.dumps({"items": items})
        )["executionArn"]
        ctx.on_cleanup(lambda arn=execution: _halt(sfn, arn))
        map_run = _wait_for(
            ctx,
            "a Map Run listed for the execution",
            lambda arn=execution: next(
                (r["mapRunArn"] for r in sfn.list_map_runs(executionArn=arn)["mapRuns"]), None
            ),
        )

        def settled(run_arn=map_run):
            d = sfn.describe_map_run(mapRunArn=run_arn)
            if d["status"] != "RUNNING" or d["itemCounts"]["running"] == want:
                return d
            return None

        desc = _wait_for(ctx, f"{want} item(s) counted running", settled)
        if desc["status"] == "RUNNING":
            return execution, map_run, desc
        cause = sfn.describe_execution(executionArn=execution).get("cause", "")
        if "assume" not in cause or attempt == 5:
            raise AssertionError(f"Map Run ended {desc['status']!r} before running: {cause[:200]!r}")
        time.sleep(min(2 ** (attempt + 1), 15))
    raise AssertionError("unreachable")


@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A Distributed Map item whose child execution waits on an activity is counted running,
    the unstarted item pending, and both count succeeded once a worker completes them in turn.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-examine-map-run.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75, retries={"max_attempts": 2}))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-mrrun-")[:64]
    machine = ctx.unique_name("sim2real-mrrun-sm-")[:80]
    activity = ctx.unique_name("sim2real-mrrun-act-")[:80]
    machine_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{machine}"

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="child-executions",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn},
                    {
                        "Effect": "Allow",
                        "Action": ["states:DescribeExecution", "states:StopExecution"],
                        "Resource": f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{machine}/*",
                    },
                ],
            }
        ),
    )

    # fixed-wait: IAM exposes no condition for a new role becoming assumable by Step Functions;
    # the Map Run assumes it several times, so a bounded restart alone cannot cover a late lapse.
    time.sleep(20)

    activity_arn = sfn.create_activity(
        name=activity, tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(
        _gone(lambda: sfn.delete_activity(activityArn=activity_arn), "ActivityDoesNotExist")
    )

    definition = {
        "StartAt": "EachItem",
        "States": {
            "EachItem": {
                "Type": "Map",
                "ItemsPath": "$.items",
                "MaxConcurrency": 1,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                    "StartAt": "AwaitWorker",
                    "States": {
                        "AwaitWorker": {
                            "Type": "Task",
                            "Resource": activity_arn,
                            "TimeoutSeconds": 600,
                            "End": True,
                        }
                    },
                },
                "End": True,
            }
        },
    }
    created = _create_machine(sfn, machine, definition, role_arn)
    ctx.on_cleanup(lambda: _drop_state_machine(sfn, created))

    items = [{"sku": "alpha"}, {"sku": "beta"}]
    execution, map_run, held = _start_until_running(ctx, sfn, created, items, 1)
    counts = held["itemCounts"]
    assert (counts["pending"], counts["succeeded"], counts["total"]) == (1, 0, 2), (
        f"with one child awaiting its worker and MaxConcurrency 1, expected pending=1 succeeded=0 "
        f"total=2, got {counts!r}"
    )
    assert held["status"] == "RUNNING", f"Map Run status was {held['status']!r}, expected RUNNING"
    assert held["executionCounts"]["running"] == 1, (
        f"expected one child execution counted running, got {held['executionCounts']!r}"
    )

    # Nothing advances while no worker polls the activity: repeated reads hold the same counts.
    for _ in range(3):
        time.sleep(2)
        again = sfn.describe_map_run(mapRunArn=map_run)["itemCounts"]
        assert again == counts, f"item counts moved with no worker polling: {counts!r} -> {again!r}"

    running = sfn.list_executions(mapRunArn=map_run, statusFilter="RUNNING")["executions"]
    assert len(running) == 1, f"expected one RUNNING child execution, got {len(running)}"

    seen = []
    for _ in items:
        task = worker.get_activity_task(activityArn=activity_arn, workerName="sim2real-worker")
        assert task.get("taskToken"), f"no activity task handed to the worker: {task!r}"
        item = json.loads(task["input"])
        seen.append(item["sku"])
        sfn.send_task_success(
            taskToken=task["taskToken"], output=json.dumps({"handled": item["sku"]})
        )

    assert sorted(seen) == ["alpha", "beta"], f"worker received items {seen!r}"

    final = _wait_for(
        ctx,
        "the parent execution to finish",
        lambda: (lambda d: d if d["status"] != "RUNNING" else None)(
            sfn.describe_execution(executionArn=execution)
        ),
    )
    assert final["status"] == "SUCCEEDED", f"parent ended {final['status']!r}"
    assert json.loads(final["output"]) == [{"handled": "alpha"}, {"handled": "beta"}], (
        f"Map output was {final['output']!r}"
    )

    done = _wait_for(
        ctx,
        "both items counted succeeded",
        lambda: (lambda d: d if d["itemCounts"]["succeeded"] == 2 else None)(
            sfn.describe_map_run(mapRunArn=map_run)
        ),
    )
    tally = done["itemCounts"]
    assert (tally["running"], tally["pending"], tally["aborted"]) == (0, 0, 0), (
        f"after both items succeeded expected running=pending=aborted=0, got {tally!r}"
    )
    assert done["status"] == "SUCCEEDED", f"Map Run ended {done['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
