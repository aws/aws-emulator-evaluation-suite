"""map-run-answer-after-child-task-timeout-rejected-and-item-counted-failed."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-run-answer-after-child-task-timeout-rejected-and-item-counted-failed"
GROUP = "distributed-map"
SERVICES = ["stepfunctions"]

_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_PARCELS = [{"tag": "amber"}, {"tag": "cobalt"}]
_UNREADY = ("States.Runtime", "States.ItemReaderFailed")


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


def _wait_for(ctx, read, ok, label: str, cap_s: float):
    """Read until ``ok(value)``, within ``cap_s`` and the runner's remaining time; raise at the end."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget:.0f}s, last read {value!r}")
        time.sleep(2)


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _machine_body(activity_arn: str) -> dict:
    """Each parcel's child runs one activity task that times out 5 s after a worker claims it."""
    return {
        "StartAt": "Sort",
        "States": {
            "Sort": {
                "Type": "Map",
                "ItemsPath": "$.parcels",
                "ToleratedFailurePercentage": 100,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                    "StartAt": "Handle",
                    "States": {
                        "Handle": {"Type": "Task", "Resource": activity_arn,
                                   "TimeoutSeconds": 5, "End": True},
                    },
                },
                "End": True,
            }
        },
    }


def _make_role(ctx, iam, machine: str) -> str:
    """An inline-policy role letting Step Functions run and read this machine's children."""
    name = ctx.unique_name("sim2real-mrlate-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]

    def remove() -> None:
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="map-children")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(remove, "NoSuchEntity"))
    prefix = f"arn:{arn.split(':')[1]}:states:{ctx.region}:{ctx.account}"
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": f"{prefix}:stateMachine:{machine}"},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": f"{prefix}:execution:{machine}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="map-children", PolicyDocument=json.dumps(grants))
    return arn


def _remove_machine(sfn, arn: str) -> None:
    """DeleteStateMachine, then read until it answers not-found or DELETING."""
    sfn.delete_state_machine(stateMachineArn=arn)
    end = time.monotonic() + 60
    while time.monotonic() < end:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("the state machine was still ACTIVE 60s after its delete")


def _halt(sfn, arn: str) -> None:
    """Stop an execution still running and wait until it and its Map Runs have ended."""
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)
    end = time.monotonic() + 50
    while time.monotonic() < end:
        busy = sfn.describe_execution(executionArn=arn)["status"] == "RUNNING" or any(
            sfn.describe_map_run(mapRunArn=r["mapRunArn"])["status"] == "RUNNING"
            for r in sfn.list_map_runs(executionArn=arn)["mapRuns"])
        if not busy:
            return
        time.sleep(2)
    raise AssertionError("the execution or its Map Run was still RUNNING 50s after the stop")


def _claim(sfn, worker, arn: str, activity_arn: str):
    """Claim one activity task as a worker; "ended" once the parent is no longer running."""
    if sfn.describe_execution(executionArn=arn)["status"] != "RUNNING":
        return "ended"
    task = worker.get_activity_task(activityArn=activity_arn, workerName="parcel-desk")
    return task if task.get("taskToken") else None


def _run_parent(ctx, sfn, worker, machine_arn: str, activity_arn: str):
    """Run the parent, answer the first claimed task and hold the second past its timeout.

    Restart a parent that ends before any claim; return its description, parcel and held task."""
    tried = []
    for attempt in range(5):
        arn = sfn.start_execution(stateMachineArn=machine_arn, name=f"round-{attempt}",
                                  input=json.dumps({"parcels": _PARCELS}))["executionArn"]
        ctx.on_cleanup(lambda a=arn: _halt(sfn, a))
        first = _wait_for(ctx, lambda a=arn: _claim(sfn, worker, a, activity_arn),
                          lambda t: t is not None, f"first task claimed after {tried!r}", 150)
        if first == "ended":
            ended = sfn.describe_execution(executionArn=arn)
            tried.append((ended["status"], ended.get("error"), ended.get("cause")))
            if ended["status"] != "SUCCEEDED" and ended.get("error") in _UNREADY:
                time.sleep(min(2 ** (attempt + 2), 20))
                continue
            raise AssertionError(f"the parent ended before any task was claimed: {tried[-1]!r}")
        answered = json.loads(first["input"])
        sfn.send_task_success(taskToken=first["taskToken"], output=json.dumps(answered))
        held = _wait_for(ctx, lambda a=arn: _claim(sfn, worker, a, activity_arn),
                         lambda t: t is not None, "second task claimed", 150)
        assert held != "ended", "the parent ended before the second parcel's task was claimed"
        parent = _wait_for(ctx, lambda a=arn: sfn.describe_execution(executionArn=a),
                           lambda d: d["status"] in _DONE, "parent execution ended", 180)
        return parent, answered, held
    raise AssertionError(f"the parent never reached its children: {tried!r}")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """In a Distributed Map, an activity answer sent after the child's task timed out is refused,
    and the Map Run counts that item failed (not timed out), beside an item answered in time.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-examine-map-run.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")
    machine = ctx.unique_name("sim2real-mrlate-sm-")
    activity = ctx.unique_name("sim2real-mrlate-act-")
    activity_arn = sfn.create_activity(
        name=activity, tags=[{"key": "sim2real", "value": activity}])["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))
    role_arn = _make_role(ctx, iam, machine)

    for attempt in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=machine, definition=json.dumps(_machine_body(activity_arn)),
                roleArn=role_arn, tags=[{"key": "sim2real", "value": machine}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _remove_machine(sfn, machine_arn),
                             "StateMachineDoesNotExist"))

    parent, answered, held = _run_parent(ctx, sfn, worker, machine_arn, activity_arn)
    late_tag = json.loads(held["input"])["tag"]
    assert {answered["tag"], late_tag} == {"amber", "cobalt"}, (
        f"the two claimed tasks carried {answered!r} and {held['input']!r}"
    )
    assert parent["status"] == "SUCCEEDED", (
        f"parent tolerating every failure ended {parent['status']!r}: {parent.get('error')!r}"
    )

    refused = _refusal(lambda: sfn.send_task_success(
        taskToken=held["taskToken"], output=json.dumps({"tag": late_tag})))
    code, message = refused
    assert code == "TaskTimedOut", f"a late answer to the timed-out task was answered {refused!r}"
    assert message == f"Task Timed Out: '{activity_arn}'", (
        f"the late answer's refusal carried message {message!r}"
    )

    runs = sfn.list_map_runs(executionArn=parent["executionArn"])["mapRuns"]
    assert len(runs) == 1, f"the parent listed {len(runs)} Map Runs, expected 1"
    mr = _wait_for(ctx, lambda: sfn.describe_map_run(mapRunArn=runs[0]["mapRunArn"]),
                   lambda d: d["status"] != "RUNNING", "Map Run ended", 60)
    assert mr["status"] == "SUCCEEDED", f"the Map Run ended {mr['status']!r}"
    keys = ("total", "pending", "running", "succeeded", "failed", "timedOut", "aborted")
    want = {"total": 2, "pending": 0, "running": 0, "succeeded": 1, "failed": 1,
            "timedOut": 0, "aborted": 0}
    got = {k: mr["itemCounts"][k] for k in keys}
    assert got == want, f"Map Run item counts {got!r}, expected {want!r}"
    got_runs = {k: mr["executionCounts"][k] for k in keys}
    assert got_runs == want, f"Map Run execution counts {got_runs!r}, expected {want!r}"

    kids = [c for page in sfn.get_paginator("list_executions").paginate(
        mapRunArn=runs[0]["mapRunArn"]) for c in page["executions"]]
    seen = {}
    for kid in kids:
        d = sfn.describe_execution(executionArn=kid["executionArn"])
        seen[json.loads(d["input"])["tag"]] = (d["status"], d.get("error"))
    assert seen == {answered["tag"]: ("SUCCEEDED", None), late_tag: ("FAILED", "States.Timeout")}, (
        f"children by parcel were {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
