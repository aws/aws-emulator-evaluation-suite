"""task-result-selector-missing-path-fails-unretried-as-runtime-error."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-result-selector-missing-path-fails-unretried-as-runtime-error"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remaining(ctx, floor_s: float = 30.0) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - 30.0)


def _describe_flow(selected_field: str) -> str:
    """One SDK Task describing an activity, its ResultSelector reading ``selected_field``, with a
    States.ParameterPathFailure retrier ahead of a States.ALL one."""
    return json.dumps({
        "StartAt": "Describe",
        "States": {
            "Describe": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:sfn:describeActivity",
                "Parameters": {"ActivityArn.$": "$.arn"},
                "ResultSelector": {"label.$": f"$.{selected_field}"},
                "Retry": [
                    {"ErrorEquals": ["States.ParameterPathFailure"], "IntervalSeconds": 1,
                     "MaxAttempts": 2, "BackoffRate": 1.0},
                    {"ErrorEquals": ["States.ALL"], "IntervalSeconds": 1, "MaxAttempts": 1,
                     "BackoffRate": 1.0},
                ],
                "End": True,
            }
        },
    })


def _discard_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine; wait until it is gone, or deleting with nothing left running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
            active = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and not active:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine not deleting after {budget_s:.0f}s: {status!r}")
        time.sleep(2.0)


def _new_machine(ctx, sfn, role_arn: str, selected_field: str, label: str) -> str:
    name = ctx.unique_name(f"sim2real-sfn-rsel-{label}-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=_describe_flow(selected_field), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))  # poll-interval: IAM trust propagation backoff
            continue
        ctx.on_cleanup(lambda a=arn: _discard_machine(sfn, a, max(20.0, (ctx.time_left() or 60.0) - 5.0)))
        return arn
    raise AssertionError("unreachable")


def _finish(ctx, sfn, sm_arn: str, activity_arn: str) -> tuple[dict, list]:
    """Run one execution to its end; return its description and its history event types."""
    arn = sfn.start_execution(stateMachineArn=sm_arn,
                              input=json.dumps({"arn": activity_arn}))["executionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.stop_execution(executionArn=a)
                             if sfn.describe_execution(executionArn=a)["status"] == "RUNNING"
                             else None, "ExecutionDoesNotExist"))
    deadline = time.monotonic() + _remaining(ctx)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING")
        time.sleep(1.0)
    kinds = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=arn):
        kinds.extend(e["type"] for e in page["events"])
    return desc, kinds


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A ResultSelector path missing from a Task's result fails the execution with States.Runtime,
    which neither a States.ParameterPathFailure nor a States.ALL retrier retries.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-rsel-"), tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))
    # Same name form, never created: describing it is refused by the service itself.
    absent_arn = activity_arn + "-gone"

    role_name = ctx.unique_name("sim2real-sfn-rsel-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="describe-activities",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "states:DescribeActivity",
            "Resource": [activity_arn, absent_arn]}]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=role_name, PolicyName="describe-activities"), "NoSuchEntity"))

    named_sm = _new_machine(ctx, sfn, role_arn, "Name", "n")
    missing_sm = _new_machine(ctx, sfn, role_arn, "Nickname", "m")

    # Legal neighbour: the selected field exists. IAM exposes no signal that the new role and
    # its policy are in effect, so only a not-yet-permitted run is repeated, a bounded number.
    ok, ok_kinds = None, []
    for attempt in range(8):
        ok, ok_kinds = _finish(ctx, sfn, named_sm, activity_arn)
        if ok["status"] == "SUCCEEDED":
            break
        time.sleep(min(3.0 * (attempt + 1), 12.0))  # poll-interval: IAM propagation backoff
    assert ok["status"] == "SUCCEEDED", f"selecting Name ended {ok['status']!r}: {ok.get('error')!r}"
    assert json.loads(ok["output"]) == {"label": activity_arn.rsplit(":", 1)[-1]}, (
        f"selecting Name produced {ok['output']!r}")
    assert ok_kinds.count("TaskScheduled") == 1, f"a clean run scheduled its task {ok_kinds.count('TaskScheduled')} times"

    # The retriers are live: a task error the service raises is retried by States.ALL once.
    gone, gone_kinds = _finish(ctx, sfn, named_sm, absent_arn)
    assert (gone["status"], gone.get("error")) == ("FAILED", "Sfn.ActivityDoesNotExistException"), (
        f"describing a missing activity ended {gone['status']!r} {gone.get('error')!r}")
    assert gone_kinds.count("TaskScheduled") == 2, (
        f"States.ALL with MaxAttempts 1 must run the failing task twice; history {gone_kinds!r}")

    # The subject: the task succeeds, its ResultSelector path does not resolve.
    bad, bad_kinds = _finish(ctx, sfn, missing_sm, activity_arn)
    assert (bad["status"], bad.get("error")) == ("FAILED", "States.Runtime"), (
        f"an unresolved ResultSelector path must fail with States.Runtime; got "
        f"{bad['status']!r} {bad.get('error')!r}")
    assert bad_kinds.count("TaskScheduled") == 1 and bad_kinds.count("TaskSucceeded") == 1, (
        f"the Runtime error must not be retried; history {bad_kinds!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
