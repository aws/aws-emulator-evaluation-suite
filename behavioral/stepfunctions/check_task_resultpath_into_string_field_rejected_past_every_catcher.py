"""task-resultpath-into-string-field-rejected-past-every-catcher."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-resultpath-into-string-field-rejected-past-every-catcher"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_NAMED = "States.ResultPathMatchFailure"
_RAISED = "States.ReferencePathConflict"
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _guarded(undo, *gone_codes: str):
    """Wrap ``undo`` so only the resource's own not-found codes are tolerated."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _until_deleted(sfn, sm_arn: str, budget_s: float) -> None:
    """Read the machine until it is not found or DELETING, raising past ``budget_s``."""
    stop_at = time.monotonic() + budget_s
    while True:
        try:
            state = sfn.describe_state_machine(stateMachineArn=sm_arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if state == "DELETING":
            return
        if time.monotonic() > stop_at:
            raise AssertionError(f"state machine still {state!r} after {budget_s}s")
        time.sleep(2)


def _exec_role(ctx) -> str:
    """An assumable role with no policy attached, enough for an activity-backed Task."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-rpm-")
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create the machine; a just-made role can be refused for a short while, so back off."""
    name = ctx.unique_name("sim2real-sfn-rpm-")
    for n in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or n == 7:
                raise
            time.sleep(min(2 ** n, 15))
            continue
        ctx.on_cleanup(lambda a=arn: _until_deleted(sfn, a, max(10.0, min(60.0, _time_left(ctx)))))
        ctx.on_cleanup(_guarded(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                                "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _drive(ctx, sfn, sm_arn: str, act_arn: str, payload: dict, reply: dict) -> tuple:
    """Start one execution, answer its activity task with ``reply``, return (describe, events)."""
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("rpm-"), input=json.dumps(payload)
    )["executionArn"]
    ctx.on_cleanup(_guarded(lambda a=exec_arn: sfn.stop_execution(executionArn=a),
                            "ExecutionDoesNotExist"))
    task = sfn.get_activity_task(activityArn=act_arn, workerName="rpm-worker")
    assert task.get("taskToken"), f"no activity task was handed out: {task!r}"
    sfn.send_task_success(taskToken=task["taskToken"], output=json.dumps(reply))

    stop_at = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 30))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > stop_at:
            raise AssertionError("execution still RUNNING after the worker answered")
        time.sleep(1)
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        events += page["events"]
    return desc, events


def _entered(events: list) -> list:
    """State names entered, in history order."""
    return [e["stateEnteredEventDetails"]["name"] for e in events
            if e["type"].endswith("StateEntered")]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Task ResultPath descending into a string field fails the execution with the terminal
    States.ReferencePathConflict, which neither a catcher naming ResultPathMatchFailure nor
    States.ALL handles; the same path into an object field takes the result.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-resultpath.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role_arn = _exec_role(ctx)
    act_arn = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-rpm-"),
                                  tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_guarded(lambda: sfn.delete_activity(activityArn=act_arn),
                            "ActivityDoesNotExist"))
    sm_arn = _machine(ctx, sfn, {
        "StartAt": "Work",
        "States": {
            "Work": {
                "Type": "Task", "Resource": act_arn, "TimeoutSeconds": 180,
                "ResultPath": "$.slot.result",
                "Catch": [
                    {"ErrorEquals": [_NAMED], "ResultPath": "$.caught", "Next": "Handled"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.caught", "Next": "Fallback"},
                ],
                "End": True,
            },
            "Handled": {"Type": "Pass", "End": True},
            "Fallback": {"Type": "Pass", "End": True},
        },
    }, role_arn)
    reply = {"score": 41}

    ok, ok_events = _drive(ctx, sfn, sm_arn, act_arn, {"slot": {"keep": 1}}, reply)
    assert ok["status"] == "SUCCEEDED", (
        f"control execution ended {ok['status']!r} ({ok.get('error')!r})"
    )
    ok_out = json.loads(ok["output"])
    assert ok_out == {"slot": {"keep": 1, "result": reply}}, (
        f"with an object at $.slot the output was {ok_out!r}, expected the result merged into it"
    )
    assert _entered(ok_events) == ["Work"], f"control entered {_entered(ok_events)!r}"

    bad, bad_events = _drive(ctx, sfn, sm_arn, act_arn, {"slot": "plain"}, reply)
    got = (bad["status"], bad.get("error"))
    assert got == ("FAILED", _RAISED), (
        f"with a string at $.slot the execution ended {got!r}, expected ('FAILED', {_RAISED!r})"
    )
    assert "output" not in bad, f"the failed execution still produced output {bad['output']!r}"
    kinds = [e["type"] for e in bad_events]
    assert "ActivitySucceeded" in kinds, (
        f"history {kinds!r} shows no ActivitySucceeded; the worker's result must have arrived"
    )
    assert _entered(bad_events) == ["Work"], (
        f"states entered were {_entered(bad_events)!r}; no catcher may take this error"
    )
    failed = [e["executionFailedEventDetails"] for e in bad_events if e["type"] == "ExecutionFailed"]
    assert len(failed) == 1 and failed[0].get("error") == _RAISED, (
        f"ExecutionFailed details were {failed!r}, expected one carrying error {_RAISED!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
