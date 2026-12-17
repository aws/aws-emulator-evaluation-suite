"""activity-worker-states-no-choice-matched-retried-by-named-retrier-then-succeeds."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-worker-states-no-choice-matched-retried-by-named-retrier-then-succeeds"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_LABEL = "ncm-retry"
_SFN_TAGS = [{"key": "sim2real", "value": _LABEL}]
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_NAMED = "States.NoChoiceMatched"
# ErrorEquals matches whole names: a name the retried one starts with is a different name.
_SHORT = "States.NoChoiceMatch"


def _undo(fn, *gone: str):
    """Cleanup calling ``fn``; only the resource's own not-found codes are swallowed."""
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return call


def _window(ctx) -> float:
    left = ctx.time_left()
    return max(30.0, (left if left is not None else 240.0) - 40.0)


def _remove_machine(sfn, arn: str) -> None:
    """Delete the machine and wait for DELETING or gone before its role is removed."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + 30.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} 30 s after its delete")
        time.sleep(2)


def _stop(sfn, arn: str) -> None:
    try:
        if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=arn, error="Teardown", cause="check finished")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
            raise


def _events(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e for page in pages for e in page["events"]]


def _take(ctx, poller, activity: str) -> dict:
    """The next task the activity hands out, long-polling until the deadline."""
    deadline = time.monotonic() + _window(ctx)
    while time.monotonic() < deadline:
        task = poller.get_activity_task(activityArn=activity, workerName="ncm-worker")
        if task.get("taskToken"):
            return task
    raise AssertionError("the activity handed out no task before the deadline")


def _terminal(ctx, sfn, arn: str) -> dict:
    deadline = time.monotonic() + _window(ctx)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING at its deadline")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task's Retry naming States.NoChoiceMatched re-runs an activity each time its worker reports
    that error, up to MaxAttempts, and the third attempt's result ends the execution; a name that
    is a prefix of it is not matched and fails the execution after one attempt.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    poller = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-ncm-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    activity = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-ncm-act-"),
                                   tags=_SFN_TAGS)["activityArn"]
    ctx.on_cleanup(_undo(lambda a=activity: sfn.delete_activity(activityArn=a),
                         "ActivityDoesNotExist"))

    definition = {
        "StartAt": "Route",
        "States": {
            "Route": {
                "Type": "Task",
                "Resource": activity,
                "TimeoutSeconds": 200,
                "ResultPath": "$.route",
                "Retry": [{"ErrorEquals": [_NAMED], "IntervalSeconds": 1,
                           "MaxAttempts": 2, "BackoffRate": 1.0}],
                "End": True,
            }
        },
    }
    name = ctx.unique_name("sim2real-sfn-ncm-")
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(name=name, definition=json.dumps(definition),
                                               roleArn=role_arn, tags=_SFN_TAGS)["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by the service at once, and nothing reports when it is.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=machine: _remove_machine(sfn, a))

    request = {"parcel": "p-88", "zone": "west"}
    execution = sfn.start_execution(stateMachineArn=machine,
                                    input=json.dumps(request))["executionArn"]
    ctx.on_cleanup(lambda a=execution: _stop(sfn, a))
    for n in (1, 2):
        task = _take(ctx, poller, activity)
        assert json.loads(task["input"]) == request, (
            f"attempt {n} was handed input {task['input']!r}, expected {request!r}"
        )
        sfn.send_task_failure(taskToken=task["taskToken"], error=_NAMED, cause=f"no rule {n}")
    third = _take(ctx, poller, activity)
    assert json.loads(third["input"]) == request, (
        f"the third attempt got input {third['input']!r}, expected {request!r}"
    )
    sfn.send_task_success(taskToken=third["taskToken"], output=json.dumps({"lane": 4}))
    done = _terminal(ctx, sfn, execution)
    assert done["status"] == "SUCCEEDED", (
        f"after two retried {_NAMED} failures the execution ended {done['status']!r} "
        f"with error {done.get('error')!r}"
    )
    assert json.loads(done["output"]) == {**request, "route": {"lane": 4}}, (
        f"output was {done.get('output')!r}"
    )
    events = _events(sfn, execution)
    assert [e["type"] for e in events].count("ActivityScheduled") == 3, (
        f"history scheduled: {[e['type'] for e in events]!r}"
    )
    failures = [(e["activityFailedEventDetails"].get("error"),
                 e["activityFailedEventDetails"].get("cause"))
                for e in events if e["type"] == "ActivityFailed"]
    assert failures == [(_NAMED, "no rule 1"), (_NAMED, "no rule 2")], (
        f"recorded failures: {failures!r}"
    )

    neighbour = sfn.start_execution(stateMachineArn=machine,
                                    input=json.dumps(request))["executionArn"]
    ctx.on_cleanup(lambda a=neighbour: _stop(sfn, a))
    only = _take(ctx, poller, activity)
    sfn.send_task_failure(taskToken=only["taskToken"], error=_SHORT, cause="prefix only")
    ended = _terminal(ctx, sfn, neighbour)
    got = (ended["status"], ended.get("error"), ended.get("cause"))
    assert got == ("FAILED", _SHORT, "prefix only"), (
        f"a prefix of the retried name ended as {got!r}"
    )
    kinds = [e["type"] for e in _events(sfn, neighbour)]
    assert kinds.count("ActivityScheduled") == 1, (
        f"a prefix of the retried name was retried: {kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
