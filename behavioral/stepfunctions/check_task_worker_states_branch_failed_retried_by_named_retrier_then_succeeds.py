"""task-worker-states-branch-failed-retried-by-named-retrier-then-succeeds."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-worker-states-branch-failed-retried-by-named-retrier-then-succeeds"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_NAME = "States.BranchFailed"
# Error names match case-sensitively, so this differs from _NAME only in its first letter.
_CASE_TWIN = "states.BranchFailed"
_LABEL = "branch-failed-retry"
_ARN_SHAPE = "arn:aws:states:{region}:{account}:{kind}:{name}"


def _gone_ok(undo, *absent: str):
    """A cleanup that accepts only the resource's own not-found codes and raises the rest."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _bound(ctx, cap_s: float) -> float:
    """A deadline for one wait, inside the time the runner still gives this check."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(20.0, min(cap_s, left - 45.0))
    return time.monotonic() + budget


def _states_role(ctx) -> str:
    """A role Step Functions may assume; activity tasks need no permissions beyond it."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-bfr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str) -> None:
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
            raise AssertionError(f"the state machine is {status!r} with {len(running)} running "
                                 "execution(s) 30 s after its delete")
        time.sleep(2)


def _machine(ctx, sfn, role: str, activity: str) -> str:
    """A one-Task machine whose only retrier names States.BranchFailed, once, and no catcher."""
    definition = {"StartAt": "Assemble", "States": {"Assemble": {
        "Type": "Task", "Resource": activity, "TimeoutSeconds": 240, "End": True,
        "Retry": [{"ErrorEquals": [_NAME], "IntervalSeconds": 1, "MaxAttempts": 1,
                   "BackoffRate": 1.0}]}}}
    name = ctx.unique_name("sim2real-sm-bfr-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role, definition=json.dumps(definition),
                tags=[{"key": "sim2real", "value": _LABEL}])["stateMachineArn"]
            break
        except ClientError as exc:
            # The role created just above may not be assumable yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    ctx.on_cleanup(_gone_ok(lambda: _drop_machine(sfn, arn), "StateMachineDoesNotExist"))
    want = _ARN_SHAPE.format(region=ctx.region, account=ctx.account, kind="stateMachine",
                             name=name)
    assert arn == want, f"CreateStateMachine returned an ARN of another shape: {arn!r}"
    return arn


def _start(ctx, sfn, machine: str, body: dict) -> str:
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(body))["executionArn"]

    def stop(a=arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(_gone_ok(stop, "ExecutionDoesNotExist"))
    return arn


def _claim(ctx, sfn, activity: str) -> dict:
    """The next task handed to a worker polling ``activity``."""
    deadline = _bound(ctx, 150.0)
    while time.monotonic() < deadline:
        task = sfn.get_activity_task(activityArn=activity, workerName="assembler")
        if task.get("taskToken"):
            return task
    raise AssertionError("no activity task was handed to the worker while the execution ran")


def _finish(ctx, sfn, execution: str) -> dict:
    deadline = _bound(ctx, 150.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("the execution was still RUNNING when its wait ran out")
        time.sleep(1)


def _events(sfn, execution: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution)
    return [e for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker failure reported as States.BranchFailed is retried by the Task retrier naming it,
    and the retry's success is the execution output; a name differing only in case is not retried.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    # GetActivityTask long-polls for up to 60 s, so the read timeout has to outlast it.
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role = _states_role(ctx)
    act_name = ctx.unique_name("sim2real-act-bfr-")
    activity = sfn.create_activity(name=act_name,
                                   tags=[{"key": "sim2real", "value": _LABEL}])["activityArn"]
    ctx.on_cleanup(_gone_ok(lambda: sfn.delete_activity(activityArn=activity),
                            "ActivityDoesNotExist"))
    want = _ARN_SHAPE.format(region=ctx.region, account=ctx.account, kind="activity",
                             name=act_name)
    assert activity == want, f"CreateActivity returned an ARN of another shape: {activity!r}"
    machine = _machine(ctx, sfn, role, activity)

    body = {"kit": "frame-7"}
    retried = _start(ctx, sfn, machine, body)
    first = _claim(ctx, sfn, activity)
    sfn.send_task_failure(taskToken=first["taskToken"], error=_NAME, cause="sub-assembly broke")
    second = _claim(ctx, sfn, activity)
    assert json.loads(second["input"]) == body, (
        f"the retried attempt was handed {second['input']!r}, expected the original {body!r}"
    )
    assert second["taskToken"] != first["taskToken"], "the retry reused the failed attempt's token"
    sfn.send_task_success(taskToken=second["taskToken"], output=json.dumps({"built": "frame-7"}))
    end = _finish(ctx, sfn, retried)
    assert end["status"] == "SUCCEEDED", (
        f"the retried execution ended {end['status']!r} with error {end.get('error')!r}"
    )
    assert json.loads(end["output"]) == {"built": "frame-7"}, (
        f"the execution output is {end['output']!r}, not the retry's result"
    )
    events = _events(sfn, retried)
    scheduled = [e for e in events if e["type"] == "ActivityScheduled"]
    assert len(scheduled) == 2, f"the activity was scheduled {len(scheduled)} time(s), expected 2"
    failures = [(e["activityFailedEventDetails"].get("error"),
                 e["activityFailedEventDetails"].get("cause"))
                for e in events if e["type"] == "ActivityFailed"]
    assert failures == [(_NAME, "sub-assembly broke")], (
        f"the history records failures {failures!r}, expected one {_NAME} failure"
    )

    twin = _start(ctx, sfn, machine, body)
    only = _claim(ctx, sfn, activity)
    sfn.send_task_failure(taskToken=only["taskToken"], error=_CASE_TWIN, cause="case differs")
    end = _finish(ctx, sfn, twin)
    got = (end["status"], end.get("error"), end.get("cause"))
    assert got == ("FAILED", _CASE_TWIN, "case differs"), (
        f"a failure named {_CASE_TWIN!r} ended {got!r}; the {_NAME} retrier must not match it"
    )
    scheduled = [e for e in _events(sfn, twin) if e["type"] == "ActivityScheduled"]
    assert len(scheduled) == 1, (
        f"the case-twin failure was scheduled {len(scheduled)} time(s), expected 1 (no retry)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
