"""parallel-sibling-failure-aborts-distributed-map-run."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-sibling-failure-aborts-distributed-map-run"
GROUP = "distributed-map"
SERVICES = ["stepfunctions"]

_ITEMS = ["north", "south", "east"]


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _limit(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else min(cap_s, max(left - 20, 5)))


def _poll(ctx, read, done, what: str, cap_s: float = 120):
    """Call ``read`` until ``done(value)`` holds; raise naming ``what`` at the deadline."""
    stop_at = _limit(ctx, cap_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop_at:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event for page in pages for event in page["events"]]


def _children(sfn, map_run_arn: str) -> list:
    pages = sfn.get_paginator("list_executions").paginate(mapRunArn=map_run_arn)
    return [item for page in pages for item in page["executions"]]


def _retire_machine(sfn, arn: str) -> None:
    """Stop any running parent (its Map Run aborts with it), then delete the state machine."""
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=arn,
                                                           statusFilter="RUNNING")
    for page in pages:
        for execution in page["executions"]:
            sfn.stop_execution(executionArn=execution["executionArn"])
    sfn.delete_state_machine(stateMachineArn=arn)


def _not_found_message(ctx, sfn, arn: str) -> str:
    """Poll DescribeStateMachine until the deleted machine answers not-found."""
    stop_at = _limit(ctx, 180)
    while True:
        try:
            desc = sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return exc.response["Error"].get("Message")
            raise
        if time.monotonic() > stop_at:
            raise AssertionError(f"state machine still {desc['status']!r} after its delete")
        time.sleep(2)


def _launch(ctx, sfn, machine_arn: str):
    """Start the parent until one of its children runs. A parent that ends first, because the new
    role is not yet usable by Step Functions, is started again a bounded number of times."""
    pause = 2.0
    for attempt in range(6):
        parent = sfn.start_execution(
            stateMachineArn=machine_arn,
            input=json.dumps({"regions": _ITEMS, "attempt": attempt}))["executionArn"]

        def observe(parent=parent):
            desc = sfn.describe_execution(executionArn=parent)
            runs = sfn.list_map_runs(executionArn=parent)["mapRuns"]
            kids = _children(sfn, runs[0]["mapRunArn"]) if runs else []
            run_desc = sfn.describe_map_run(mapRunArn=runs[0]["mapRunArn"]) if runs else None
            return desc, runs, kids, run_desc

        desc, runs, kids, _ = _poll(
            ctx, observe,
            lambda v: v[0]["status"] != "RUNNING" or any(k["status"] == "RUNNING" for k in v[2]),
            "a child execution running or the parent ending")
        if desc["status"] == "RUNNING":
            return parent, attempt, runs, kids
        if attempt == 5:
            raise AssertionError(f"no parent reached a running child; last parent {desc!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """When a Parallel branch fails while a sibling Distributed Map is running, the Map state is
    aborted: the parent history records MapStateAborted and MapRunAborted and the Map Run ends ABORTED.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    # GetActivityTask holds the connection open for up to 60 s.
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    machine_name = ctx.unique_name("sim2real-behav-sfn-mra-")
    machine_arn_expected = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{machine_name}"

    gate_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-behav-sfn-mra-gate-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=gate_arn),
                             "ActivityDoesNotExist"))

    role = ctx.unique_name("sim2real-behav-sfn-mra-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    # A Distributed Map starts its child executions with the state machine's own role.
    iam.put_role_policy(
        RoleName=role, PolicyName="run-own-children",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "states:StartExecution",
                 "Resource": machine_arn_expected},
                {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
                 "Resource": f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{machine_name}/*"},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="run-own-children"),
        "NoSuchEntity"))

    definition = {
        "StartAt": "Fork",
        "States": {"Fork": {"Type": "Parallel", "End": True, "Branches": [
            {"StartAt": "FanOut", "States": {"FanOut": {
                "Type": "Map", "ItemsPath": "$.regions", "MaxConcurrency": 1, "End": True,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                    "StartAt": "Linger",
                    "States": {"Linger": {"Type": "Wait", "Seconds": 300, "End": True}},
                },
            }}},
            {"StartAt": "Gate", "States": {"Gate": {
                "Type": "Task", "Resource": gate_arn, "TimeoutSeconds": 240, "End": True}}},
        ]}},
    }
    pause = 1.0
    for attempt in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=machine_name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is refused until IAM has propagated it to Step Functions.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: _retire_machine(sfn, machine_arn),
                             "StateMachineDoesNotExist"))
    assert machine_arn == machine_arn_expected, f"state machine ARN was {machine_arn!r}"

    parent, attempt, runs, running = _launch(ctx, sfn, machine_arn)
    assert len(runs) == 1, f"expected one Map Run for the parent, got {runs!r}"
    map_run_arn = runs[0]["mapRunArn"]
    assert all(x["status"] == "RUNNING" for x in running), f"children before the abort: {running!r}"

    # Fail the sibling branch while the Map Run is in progress; pass over a stale earlier task.
    for _ in range(6):
        task = worker.get_activity_task(activityArn=gate_arn, workerName="sim2real-gate")
        if task.get("taskToken") and json.loads(task["input"]).get("attempt") == attempt:
            break
    else:
        raise AssertionError("the running parent's Gate activity task was never handed out")
    sfn.send_task_failure(taskToken=task["taskToken"], error="Gate.Closed",
                          cause="sibling branch refused")

    parent_desc = _poll(ctx, lambda: sfn.describe_execution(executionArn=parent),
                        lambda d: d["status"] != "RUNNING", "the parent execution ending")
    assert parent_desc["status"] == "FAILED", f"parent ended {parent_desc!r}"
    assert (parent_desc.get("error"), parent_desc.get("cause")) == (
        "Gate.Closed", "sibling branch refused"), (
        f"parent error/cause were {(parent_desc.get('error'), parent_desc.get('cause'))!r}")

    kinds = [e["type"] for e in _history(sfn, parent)]
    for kind in ("MapRunStarted", "MapStateAborted", "MapRunAborted", "ParallelStateFailed"):
        assert kinds.count(kind) == 1, f"expected one {kind}, parent history {kinds!r}"
    for kind in ("MapRunSucceeded", "MapRunFailed", "MapStateSucceeded", "MapStateFailed",
                 "MapStateExited"):
        assert kind not in kinds, f"{kind} recorded for an aborted Map: {kinds!r}"
    assert kinds.index("MapRunStarted") < kinds.index("MapRunAborted"), (
        f"MapRunAborted precedes MapRunStarted: {kinds!r}")
    assert kinds[-1] == "ExecutionFailed", f"parent history did not end in ExecutionFailed: {kinds!r}"

    drained = _poll(ctx, lambda: sfn.describe_map_run(mapRunArn=map_run_arn),
                    lambda d: d["status"] != "RUNNING" and d["executionCounts"]["running"] == 0,
                    "the Map Run draining", cap_s=150)
    counts = drained["executionCounts"]
    assert drained["status"] == "ABORTED", f"Map Run status was {drained['status']!r}"
    assert counts["total"] == len(_ITEMS), f"Map Run counted {counts!r} for {len(_ITEMS)} items"
    assert counts["succeeded"] == 0 and counts["failed"] == 0, f"Map Run counts {counts!r}"
    assert counts["aborted"] >= 1, f"no child counted aborted: {counts!r}"
    children = _children(sfn, map_run_arn)
    assert children and all(x["status"] == "ABORTED" for x in children), (
        f"child executions after the abort: {[x['status'] for x in children]!r}")

    sfn.delete_state_machine(stateMachineArn=machine_arn)
    message = _not_found_message(ctx, sfn, machine_arn)
    assert message == f"State Machine Does Not Exist: '{machine_arn}'", (
        f"DescribeStateMachine after the delete answered {message!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
