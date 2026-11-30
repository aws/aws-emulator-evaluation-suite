"""task-parameters-over-payload-quota-not-retried-by-retrier-naming-it-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-parameters-over-payload-quota-not-retried-by-retrier-naming-it-rejected"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_TAGS = [{"key": "sim2real", "value": "data-limit-retrier"}]
# One 200 000-character string keeps the execution input under the 256 KiB quota; five copies
# of it in the Task's Parameters put the effective task input far past it.
_BIG = "q" * 200_000
_COPIES = ("c1", "c2", "c3", "c4", "c5")
_PICK = "States.ArrayGetItem($.blobs, $$.State.RetryCount)"


def _wait_window(ctx, floor_s: float = 30.0) -> float:
    """Seconds a wait may take: what the runner leaves minus a teardown margin, never below floor."""
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - 45.0)


def _tolerate(undo, *missing: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return call


def _drop_machine(sfn, arn: str, window_s: float) -> None:
    """Delete the machine, then wait until it is gone, so its role outlives it."""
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
            raise AssertionError(f"state machine still present {window_s:.0f} s after its delete")
        time.sleep(2)


def _end_if_running(sfn, arn: str) -> None:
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


def _serve(ctx, sfn, worker, activity_arn: str, exec_arn: str, limit: int) -> list:
    """Answer activity tasks for one execution until it ends; returns each task's input.

    The first task is failed with Probe.Again, every later one succeeds.
    """
    inputs = []
    deadline = time.monotonic() + _wait_window(ctx)
    while time.monotonic() < deadline:
        if sfn.describe_execution(executionArn=exec_arn)["status"] != "RUNNING":
            return inputs
        task = worker.get_activity_task(activityArn=activity_arn, workerName="quota-probe")
        token = task.get("taskToken")
        if not token:
            continue
        inputs.append(json.loads(task["input"]))
        assert len(inputs) <= limit, (
            f"activity handed out {len(inputs)} task(s), at most {limit} expected; "
            f"input sizes {[len(json.dumps(i)) for i in inputs]!r}"
        )
        if len(inputs) == 1:
            worker.send_task_failure(taskToken=token, error="Probe.Again", cause="first attempt")
        else:
            worker.send_task_success(taskToken=token, output=json.dumps({"shipped": len(inputs)}))
        _brief_wait(sfn, exec_arn)
    raise AssertionError(f"execution still RUNNING when the wait ran out; {len(inputs)} task(s)")


def _settled(ctx, sfn, exec_arn: str) -> dict:
    deadline = time.monotonic() + _wait_window(ctx, 20.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        assert time.monotonic() < deadline, "execution never left RUNNING"
        time.sleep(1)


def _event_types(sfn, exec_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e["type"] for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Task Parameters past the 256 KiB payload quota fail the execution with
    States.DataLimitExceeded and never reach the activity, even under a retrier naming that error,
    while a retried task error re-evaluates Parameters with the next $$.State.RetryCount.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/service-quotas.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-contextobject.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-dl-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": "data-limit-retrier"}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerate(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    activity_arn = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-dl-act-"),
                                       tags=_TAGS)["activityArn"]
    ctx.on_cleanup(_tolerate(lambda a=activity_arn: sfn.delete_activity(activityArn=a),
                             "ActivityDoesNotExist"))

    params = {f"{key}.$": _PICK for key in _COPIES}
    params["attempt.$"] = "$$.State.RetryCount"
    definition = {
        "StartAt": "Ship",
        "TimeoutSeconds": 240,
        "States": {
            "Ship": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 120,
                "Parameters": params,
                "Retry": [
                    {"ErrorEquals": ["States.DataLimitExceeded"], "IntervalSeconds": 1,
                     "MaxAttempts": 1, "BackoffRate": 1.0},
                    {"ErrorEquals": ["Probe.Again"], "IntervalSeconds": 1,
                     "MaxAttempts": 1, "BackoffRate": 1.0},
                ],
                "End": True,
            },
        },
    }
    name = ctx.unique_name("sim2real-sfn-dl-")
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(name=name, definition=json.dumps(definition),
                                               roleArn=role_arn, type="STANDARD",
                                               tags=_TAGS)["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable at once; nothing reports when it becomes so.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=machine: _drop_machine(sfn, a, 20.0))

    # Control: a retried task error re-evaluates Parameters, and RetryCount 1 picks the 2nd blob.
    ok = sfn.start_execution(stateMachineArn=machine,
                             input=json.dumps({"blobs": ["tiny", "small"]}))["executionArn"]
    ctx.on_cleanup(lambda a=ok: _end_if_running(sfn, a))
    served = _serve(ctx, sfn, worker, activity_arn, ok, 2)
    ok_desc = _settled(ctx, sfn, ok)
    assert ok_desc["status"] == "SUCCEEDED", (
        f"control execution ended {ok_desc['status']!r} error={ok_desc.get('error')!r}"
    )
    want = [dict({key: "tiny" for key in _COPIES}, attempt=0),
            dict({key: "small" for key in _COPIES}, attempt=1)]
    assert served == want, f"control task inputs {served!r}, expected {want!r}"
    assert json.loads(ok_desc["output"]) == {"shipped": 2}, (
        f"control output {ok_desc.get('output')!r}, expected the second attempt's result"
    )

    # Broken: attempt 0 builds five copies of the big blob; a retry would pick "small" and run.
    over = sfn.start_execution(stateMachineArn=machine,
                               input=json.dumps({"blobs": [_BIG, "small"]}))["executionArn"]
    ctx.on_cleanup(lambda a=over: _end_if_running(sfn, a))
    over_desc = _settled(ctx, sfn, over)
    kinds = _event_types(sfn, over)
    assert over_desc["status"] == "FAILED", (
        f"the over-quota Task input ended {over_desc['status']!r}, expected FAILED; "
        f"history {kinds!r}"
    )
    assert over_desc.get("error") == "States.DataLimitExceeded", (
        f"expected error 'States.DataLimitExceeded', got {over_desc.get('error')!r}"
    )
    assert "ActivityScheduled" not in kinds and kinds[-1] == "ExecutionFailed", (
        f"an over-quota Task input must never reach the activity: history {kinds!r}"
    )

    # Deleting a machine finishes in the background; its role must outlive it.
    _drop_machine(sfn, machine, _wait_window(ctx))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
