"""map-run-abort-rejects-worker-success-for-its-started-item."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-run-abort-rejects-worker-success-for-its-started-item"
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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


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
    "axis:rejection",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Once a Distributed Map's parent is stopped, a worker's success for an item still in flight
    is refused, while the success it sent before the stop counts that item succeeded.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-examine-map-run.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75, retries={"max_attempts": 2}))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-mrtok-")[:64]
    machine = ctx.unique_name("sim2real-mrtok-sm-")[:80]
    activity = ctx.unique_name("sim2real-mrtok-act-")[:80]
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
        "StartAt": "PerParcel",
        "States": {
            "PerParcel": {
                "Type": "Map",
                "ItemsPath": "$.items",
                "MaxConcurrency": 2,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                    "StartAt": "Ship",
                    "States": {
                        "Ship": {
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

    items = [{"parcel": "p-1"}, {"parcel": "p-2"}]
    execution, map_run, _ = _start_until_running(ctx, sfn, created, items, 2)

    tokens = []
    for _ in items:
        task = worker.get_activity_task(activityArn=activity_arn, workerName="sim2real-shipper")
        assert task.get("taskToken"), f"no activity task handed to the worker: {task!r}"
        tokens.append(task["taskToken"])
    first, second = tokens

    sfn.send_task_success(taskToken=first, output=json.dumps({"shipped": True}))
    _wait_for(
        ctx,
        "the first item counted succeeded",
        lambda: sfn.describe_map_run(mapRunArn=map_run)["itemCounts"]["succeeded"] == 1,
    )

    sfn.stop_execution(executionArn=execution)

    def settled():
        d = sfn.describe_map_run(mapRunArn=map_run)
        if d["status"] != "RUNNING" and d["itemCounts"]["running"] == 0:
            return d
        return None

    stopped = _wait_for(ctx, "the Map Run to settle after the stop", settled)
    assert stopped["status"] == "ABORTED", f"Map Run of a stopped parent is {stopped['status']!r}"

    late_code, late_text = _refusal(
        lambda: sfn.send_task_success(taskToken=second, output=json.dumps({"shipped": True}))
    )
    assert late_code == "TaskTimedOut", f"late success was refused with code {late_code!r}"
    late_tail = f":activity:{activity}'"
    assert late_text.startswith("Task Timed Out: '") and late_text.endswith(late_tail), (
        f"late success refusal does not name the timed-out activity task: {late_text!r}"
    )

    tally = sfn.describe_map_run(mapRunArn=map_run)["itemCounts"]
    seen = {k: tally[k] for k in ("succeeded", "aborted", "running", "total")}
    assert seen == {"succeeded": 1, "aborted": 1, "running": 0, "total": 2}, (
        f"the refused success changed the item counts: {seen!r}"
    )
    kids = sorted(c["status"] for c in sfn.list_executions(mapRunArn=map_run)["executions"])
    assert kids == ["ABORTED", "SUCCEEDED"], f"child execution statuses were {kids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
