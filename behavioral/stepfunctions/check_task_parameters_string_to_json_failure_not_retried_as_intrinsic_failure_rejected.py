"""task-parameters-string-to-json-failure-not-retried-as-intrinsic-failure-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-parameters-string-to-json-failure-not-retried-as-intrinsic-failure-rejected"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_LABEL = [{"key": "sim2real", "value": "intrinsic-retrier"}]


def _window(ctx, floor_s: float = 30.0) -> float:
    """How long a wait may last: the runner's remaining budget less a teardown margin, floored."""
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - 45.0)


def _quiet_missing(undo, *codes: str):
    """Call ``undo``; a not-found answer among ``codes`` means it is already gone."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


def _retire_machine(sfn, arn: str, window_s: float) -> None:
    """Delete the machine and wait for it to disappear, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + window_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still listed {window_s:.0f} s after its delete")
        time.sleep(2)


def _halt(sfn, arn: str) -> None:
    try:
        if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=arn, error="Cleanup", cause="check teardown")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
            raise


def _brief_wait(sfn, exec_arn: str, window_s: float = 10.0) -> None:
    """Poll briefly after answering a task, so a finished execution is seen before a long poll."""
    deadline = time.monotonic() + window_s
    while time.monotonic() < deadline:
        if sfn.describe_execution(executionArn=exec_arn)["status"] != "RUNNING":
            return
        time.sleep(1)


def _work(ctx, sfn, worker, activity_arn: str, exec_arn: str) -> list:
    """Act as the activity worker until the execution ends: fail the first task, pass the rest."""
    got = []
    deadline = time.monotonic() + _window(ctx)
    while time.monotonic() < deadline:
        if sfn.describe_execution(executionArn=exec_arn)["status"] != "RUNNING":
            return got
        task = worker.get_activity_task(activityArn=activity_arn, workerName="intrinsic-probe")
        token = task.get("taskToken")
        if not token:
            continue
        got.append(json.loads(task["input"]))
        assert len(got) <= 2, f"activity handed out {len(got)} tasks, at most 2 expected: {got!r}"
        if len(got) == 1:
            worker.send_task_failure(taskToken=token, error="Worker.Busy", cause="first attempt")
        else:
            worker.send_task_success(taskToken=token, output=json.dumps(got[-1]))
        _brief_wait(sfn, exec_arn)
    raise AssertionError(f"execution still RUNNING when the wait ran out; tasks {got!r}")


def _terminal(ctx, sfn, exec_arn: str) -> dict:
    deadline = time.monotonic() + _window(ctx, 20.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        assert time.monotonic() < deadline, "execution never left RUNNING"
        time.sleep(1)


def _events(sfn, exec_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e["type"] for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """States.StringToJson over malformed text in a Task's Parameters fails the execution with
    States.Runtime, so a retrier naming States.IntrinsicFailure never retries it and the activity
    is never scheduled; well-formed text parses and a retried task error re-parses the next item.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-if-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                               Tags=[{"Key": "sim2real", "Value": "intrinsic-retrier"}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet_missing(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    activity_arn = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-if-act-"),
                                       tags=_LABEL)["activityArn"]
    ctx.on_cleanup(_quiet_missing(lambda a=activity_arn: sfn.delete_activity(activityArn=a),
                                  "ActivityDoesNotExist"))

    definition = {
        "StartAt": "Parse",
        "TimeoutSeconds": 240,
        "States": {
            "Parse": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 120,
                "Parameters": {
                    "doc.$": "States.StringToJson(States.ArrayGetItem($.docs, $$.State.RetryCount))",
                },
                "Retry": [
                    {"ErrorEquals": ["States.IntrinsicFailure"], "IntervalSeconds": 1,
                     "MaxAttempts": 1, "BackoffRate": 1.0},
                    {"ErrorEquals": ["Worker.Busy"], "IntervalSeconds": 1,
                     "MaxAttempts": 1, "BackoffRate": 1.0},
                ],
                "End": True,
            },
        },
    }
    name = ctx.unique_name("sim2real-sfn-if-")
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(name=name, definition=json.dumps(definition),
                                               roleArn=role_arn, type="STANDARD",
                                               tags=_LABEL)["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable at once; nothing reports when it becomes so.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=machine: _retire_machine(sfn, a, 20.0))

    # Legal neighbour: both items are well-formed; the retried attempt parses the second one.
    fine = sfn.start_execution(stateMachineArn=machine, input=json.dumps(
        {"docs": ['{"n": 1}', '{"n": 2, "tag": "b"}']}))["executionArn"]
    ctx.on_cleanup(lambda a=fine: _halt(sfn, a))
    got = _work(ctx, sfn, worker, activity_arn, fine)
    fine_desc = _terminal(ctx, sfn, fine)
    assert fine_desc["status"] == "SUCCEEDED", (
        f"well-formed execution ended {fine_desc['status']!r} error={fine_desc.get('error')!r}"
    )
    assert got == [{"doc": {"n": 1}}, {"doc": {"n": 2, "tag": "b"}}], (
        f"task inputs {got!r}, expected each attempt to receive the parsed item it picked"
    )
    assert json.loads(fine_desc["output"]) == {"doc": {"n": 2, "tag": "b"}}, (
        f"execution output {fine_desc.get('output')!r}, expected the second attempt's result"
    )

    # Broken: the first item is not JSON; a retry would parse the second item and schedule it.
    broken = sfn.start_execution(stateMachineArn=machine, input=json.dumps(
        {"docs": ["{n: 1", '{"n": 2}']}))["executionArn"]
    ctx.on_cleanup(lambda a=broken: _halt(sfn, a))
    broken_desc = _terminal(ctx, sfn, broken)
    kinds = _events(sfn, broken)
    assert broken_desc["status"] == "FAILED", (
        f"malformed StringToJson input ended {broken_desc['status']!r}, expected FAILED; "
        f"history {kinds!r}"
    )
    assert broken_desc.get("error") == "States.Runtime", (
        f"expected error 'States.Runtime', got {broken_desc.get('error')!r} "
        f"cause={broken_desc.get('cause', '')[:300]!r}"
    )
    assert "ActivityScheduled" not in kinds and kinds[-1] == "ExecutionFailed", (
        f"a Parameters intrinsic failure must never reach the activity: history {kinds!r}"
    )

    # Deleting a machine finishes in the background; its role must outlive it.
    _retire_machine(sfn, machine, _window(ctx))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
