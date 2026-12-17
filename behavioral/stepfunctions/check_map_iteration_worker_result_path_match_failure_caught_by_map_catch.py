"""map-iteration-worker-result-path-match-failure-caught-by-map-catch."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-iteration-worker-result-path-match-failure-caught-by-map-catch"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_NAME = "States.ResultPathMatchFailure"
_SIBLING = "States.ReferencePathConflict"
_CAUSE = "slot could not be written"
_LABEL = "map-rpmf-catch"


def _swallow_absent(undo, *absent: str):
    """A cleanup where only the resource's own not-found codes are taken as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _until(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(20.0, min(cap_s, left - 45.0)))


def _definition(activity: str) -> dict:
    """An inline Map, one item at a time, whose catchers list the sibling reserved name first."""
    return {"StartAt": "Sort", "States": {
        "Sort": {
            "Type": "Map", "ItemsPath": "$.bins", "MaxConcurrency": 1,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "INLINE"},
                "StartAt": "Place",
                "States": {"Place": {"Type": "Task", "Resource": activity,
                                     "TimeoutSeconds": 240, "End": True}},
            },
            "ResultPath": "$.placed",
            "Catch": [
                {"ErrorEquals": [_SIBLING], "ResultPath": "$.fault", "Next": "Sibling"},
                {"ErrorEquals": [_NAME], "ResultPath": "$.fault", "Next": "Matched"},
                {"ErrorEquals": ["States.ALL"], "ResultPath": "$.fault", "Next": "Anything"},
            ],
            "End": True,
        },
        "Sibling": {"Type": "Pass", "Result": "sibling", "ResultPath": "$.route", "End": True},
        "Matched": {"Type": "Pass", "Result": "matched", "ResultPath": "$.route", "End": True},
        "Anything": {"Type": "Pass", "Result": "anything", "ResultPath": "$.route", "End": True},
    }}


def _settle_machine(sfn, arn: str) -> None:
    """Delete the machine; done once it is gone, or DELETING with no execution left on its role."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 30.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING",
                                      maxResults=1)["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine is {status!r} 30 s after its delete")
        time.sleep(2)


def _build(ctx, sfn) -> tuple[str, str]:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-rpm-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow_absent(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    act_name = ctx.unique_name("sim2real-act-rpm-")
    activity = sfn.create_activity(name=act_name,
                                   tags=[{"key": "sim2real", "value": _LABEL}])["activityArn"]
    ctx.on_cleanup(_swallow_absent(lambda: sfn.delete_activity(activityArn=activity),
                                   "ActivityDoesNotExist"))
    assert activity == f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{act_name}", (
        f"CreateActivity returned an ARN of another shape: {activity!r}"
    )

    sm_name = ctx.unique_name("sim2real-sm-rpm-")
    for attempt in range(8):
        try:
            machine = sfn.create_state_machine(
                name=sm_name, roleArn=role_arn, definition=json.dumps(_definition(activity)),
                tags=[{"key": "sim2real", "value": _LABEL}])["stateMachineArn"]
            break
        except ClientError as exc:
            # The role created just above may not be assumable yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    ctx.on_cleanup(_swallow_absent(lambda: _settle_machine(sfn, machine),
                                   "StateMachineDoesNotExist"))
    assert machine == f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{sm_name}", (
        f"CreateStateMachine returned an ARN of another shape: {machine!r}"
    )
    return activity, machine


def _launch(ctx, sfn, machine: str, bins: list) -> str:
    arn = sfn.start_execution(stateMachineArn=machine,
                              input=json.dumps({"bins": bins}))["executionArn"]

    def stop(a=arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(_swallow_absent(stop, "ExecutionDoesNotExist"))
    return arn


def _work(ctx, sfn, activity: str, bins: list, failing: str) -> list:
    """Answer iteration tasks until every bin is answered or ``failing`` has reported the error."""
    seen = []
    deadline = _until(ctx, 180.0)
    while failing not in seen and len(seen) < len(bins):
        if time.monotonic() > deadline:
            raise AssertionError(f"only the tasks {seen!r} arrived for the bins {bins!r}")
        task = sfn.get_activity_task(activityArn=activity, workerName="sorter")
        if not task.get("taskToken"):
            continue
        item = json.loads(task["input"])
        seen.append(item)
        if item == failing:
            sfn.send_task_failure(taskToken=task["taskToken"], error=_NAME, cause=_CAUSE)
        else:
            sfn.send_task_success(taskToken=task["taskToken"], output=json.dumps({"bin": item}))
    return seen


def _terminal(ctx, sfn, execution: str) -> dict:
    deadline = _until(ctx, 150.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("the execution was still RUNNING when its wait ran out")
        time.sleep(1)


def _entered(sfn, execution: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution)
    return [e["stateEnteredEventDetails"]["name"] for page in pages for e in page["events"]
            if e["type"] == "PassStateEntered"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Map iteration whose worker reports States.ResultPathMatchFailure fails the Map, and the Map
    catcher naming it takes the error and cause, past an earlier catcher naming a sibling name.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    # GetActivityTask long-polls for up to 60 s, so the read timeout has to outlast it.
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    activity, machine = _build(ctx, sfn)

    clean = _launch(ctx, sfn, machine, ["north", "south"])
    handed = _work(ctx, sfn, activity, ["north", "south"], failing="")
    assert sorted(handed) == ["north", "south"], f"the iterations handed out {handed!r}"
    done = _terminal(ctx, sfn, clean)
    assert done["status"] == "SUCCEEDED", (
        f"the all-answered Map ended {done['status']!r} with error {done.get('error')!r}"
    )
    out = json.loads(done["output"])
    assert out == {"bins": ["north", "south"], "placed": [{"bin": "north"}, {"bin": "south"}]}, (
        f"the all-answered Map produced {out!r}"
    )

    broken = _launch(ctx, sfn, machine, ["east", "west"])
    handed = _work(ctx, sfn, activity, ["east", "west"], failing="west")
    assert "west" in handed and len(handed) == len(set(handed)), (
        f"the iterations handed out {handed!r}, expected 'west' once"
    )
    caught = _terminal(ctx, sfn, broken)
    assert caught["status"] == "SUCCEEDED", (
        f"the failed iteration's execution ended {caught['status']!r} "
        f"({caught.get('error')!r}); the Map catcher should have handled it"
    )
    out = json.loads(caught["output"])
    want = {"bins": ["east", "west"], "fault": {"Error": _NAME, "Cause": _CAUSE},
            "route": "matched"}
    assert out == want, f"the caught Map produced {out!r}, expected {want!r}"
    entered = _entered(sfn, broken)
    assert entered == ["Matched"], (
        f"after the iteration failed the execution entered {entered!r}, expected only Matched"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
