"""retrier-with-toleratedfailurepercentage-rejected-plain-retrier-counts-attempts."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrier-with-toleratedfailurepercentage-rejected-plain-retrier-counts-attempts"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_BUSY = "Stock.Busy"
_RETRIES = 2


def _absorb_not_found(action, *codes: str):
    """Teardown wrapper: ``codes`` mean the resource is already gone; anything else raises."""

    def go() -> None:
        try:
            action()
        except ClientError as problem:
            if problem.response["Error"]["Code"] not in codes:
                raise

    return go


def _refusal(call) -> tuple:
    """(code, message) of the refused ``call``; raises if the call is accepted."""
    try:
        accepted = call()
    except ClientError as problem:
        err = problem.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {accepted!r}")


def _seconds(ctx, most: float) -> float:
    left = ctx.time_left()
    return most if left is None else max(5.0, min(most, left - 30.0))


def _document(activity_arn: str, *, extra_retry_field: dict | None = None) -> dict:
    retrier = {
        "ErrorEquals": [_BUSY],
        "IntervalSeconds": 1,
        "MaxAttempts": _RETRIES,
        "BackoffRate": 1.0,
    }
    if extra_retry_field:
        retrier.update(extra_retry_field)
    return {
        "StartAt": "Allocate",
        "States": {
            "Allocate": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 120,
                "Retry": [retrier],
                "Catch": [{"ErrorEquals": [_BUSY], "ResultPath": "$.gaveUp", "Next": "Exhausted"}],
                "End": True,
            },
            "Exhausted": {"Type": "Pass", "End": True},
        },
    }


def _role_for_states(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sfn-retrier-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(policy),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_absorb_not_found(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    return role_arn


def _remove_machine(sfn, arn: str) -> None:
    """Delete the idle machine, then wait for DELETING or not-found so the role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(20):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as problem:
            if problem.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(1.0)
    raise AssertionError("state machine was not DELETING 20s after DeleteStateMachine")


def _create(ctx, sfn, name: str, role_arn: str, document: dict) -> str:
    """CreateStateMachine, retrying only a new role's AccessDenied, at most 10 times."""
    for n in range(1, 11):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(document),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as problem:
            if problem.response["Error"]["Code"] != "AccessDeniedException" or n == 10:
                raise
            time.sleep(min(10.0, 2.0 * n))
            continue
        ctx.on_cleanup(lambda a=arn: _remove_machine(sfn, a))
        return arn
    raise AssertionError("unreachable")


def _names_listed(sfn) -> set:
    pages = sfn.get_paginator("list_state_machines").paginate()
    return {m["name"] for page in pages for m in page["stateMachines"]}


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A retrier carrying ToleratedFailurePercentage, a Map-only field, is refused at create;
    the same retrier without it runs one attempt plus MaxAttempts retries before its Catch.
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))

    activity = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-alloc-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(
        _absorb_not_found(lambda: sfn.delete_activity(activityArn=activity), "ActivityDoesNotExist")
    )
    role_arn = _role_for_states(ctx)

    # Legal neighbour first: the plain retrier is accepted and runs.
    plain = _document(activity)
    good_name = ctx.unique_name("sim2real-sfn-retrier-")
    machine = _create(ctx, sfn, good_name, role_arn, plain)
    run_arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"sku": "B-2"}))[
        "executionArn"
    ]

    def stop_run() -> None:
        if sfn.describe_execution(executionArn=run_arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=run_arn)

    ctx.on_cleanup(stop_run)
    for attempt in range(_RETRIES + 1):
        task = worker.get_activity_task(activityArn=activity, workerName="allocator")
        assert task.get("taskToken"), f"attempt {attempt + 1} was never handed out: {task!r}"
        worker.send_task_failure(taskToken=task["taskToken"], error=_BUSY, cause=f"try {attempt}")
    stop_by = time.monotonic() + _seconds(ctx, 90.0)
    while (desc := sfn.describe_execution(executionArn=run_arn))["status"] == "RUNNING":
        assert time.monotonic() < stop_by, "retried execution did not finish in time"
        time.sleep(1.5)
    assert desc["status"] == "SUCCEEDED", f"retried execution ended {desc['status']!r}"
    assert json.loads(desc["output"]) == {
        "sku": "B-2",
        "gaveUp": {"Error": _BUSY, "Cause": f"try {_RETRIES}"},
    }, f"retried execution output was {desc['output']!r}"
    history = [
        e
        for page in sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
        for e in page["events"]
    ]
    scheduled = [e for e in history if e["type"] == "ActivityScheduled"]
    failures = [
        e["activityFailedEventDetails"]["cause"] for e in history if e["type"] == "ActivityFailed"
    ]
    assert len(scheduled) == _RETRIES + 1, f"{len(scheduled)} attempts scheduled, expected 3"
    assert failures == [f"try {i}" for i in range(_RETRIES + 1)], f"failure causes {failures!r}"

    # The one change: ToleratedFailurePercentage inside the retrier.
    bad_name = ctx.unique_name("sim2real-sfn-retrier-")
    flawed = _document(activity, extra_retry_field={"ToleratedFailurePercentage": 50})

    def attempt_create():
        made = sfn.create_state_machine(
            name=bad_name,
            definition=json.dumps(flawed),
            roleArn=role_arn,
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        ctx.on_cleanup(lambda a=made["stateMachineArn"]: _remove_machine(sfn, a))
        return made

    got = _refusal(attempt_create)
    assert got == (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Field"
        " 'ToleratedFailurePercentage' is not supported at /States/Allocate/Retry[0]'",
    ), f"refusal was {got!r}"
    listed = _names_listed(sfn)
    assert good_name in listed, "the accepted state machine is missing from ListStateMachines"
    assert bad_name not in listed, "the refused state machine was created anyway"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
