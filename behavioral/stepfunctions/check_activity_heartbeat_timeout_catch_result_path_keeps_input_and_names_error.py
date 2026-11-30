"""activity-heartbeat-timeout-catch-result-path-keeps-input-and-names-error."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-heartbeat-timeout-catch-result-path-keeps-input-and-names-error"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_HEARTBEAT_S = 10
_HEARTBEAT_ERROR = "States.HeartbeatTimeout"
_RECORDED_ERROR = "States.Timeout"


def _window(ctx, cap_s: float) -> float:
    """Seconds a wait may take: at most ``cap_s``, never past the runner's budget, never under 5."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 20.0))


def _swallow(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _make_role(ctx) -> str:
    """An execution role states.amazonaws.com may assume; an activity task needs no permission."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-hbcatch-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _make_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """Create the machine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-hbcatch-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    ctx.on_cleanup(_swallow(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                            "StateMachineDoesNotExist"))
    return arn


def _start(ctx, sfn, machine_arn: str, payload: dict) -> str:
    arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))["executionArn"]

    def stop_if_running(a=arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(stop_if_running)
    return arn


def _claim(ctx, poller, activity_arn: str) -> dict:
    """Take the scheduled activity task as a worker would; a long poll may return empty once."""
    deadline = time.monotonic() + _window(ctx, 150.0)
    while time.monotonic() < deadline:
        task = poller.get_activity_task(activityArn=activity_arn, workerName="hb-worker")
        if task.get("taskToken"):
            return task
    raise AssertionError("no activity task was handed to the worker before the deadline")


def _settle(ctx, sfn, execution_arn: str) -> dict:
    deadline = time.monotonic() + _window(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after its wait: {desc['status']!r}")
        time.sleep(2.0)


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a refused call returns; an accepted call fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _history(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [e for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A claimed activity task that stops heartbeating is caught by a States.HeartbeatTimeout
    catcher, which records States.Timeout with an empty Cause at its ResultPath beside the state
    input; a worker that heartbeats and answers in time gets its result written instead."""
    sfn = ctx.client("stepfunctions")
    poller = ctx.client("stepfunctions", config=Config(read_timeout=75))

    role_arn = _make_role(ctx)
    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-hbcatch-act-"), tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_swallow(lambda: sfn.delete_activity(activityArn=activity_arn),
                            "ActivityDoesNotExist"))

    machine_arn = _make_machine(ctx, sfn, role_arn, {
        "StartAt": "AwaitWorker",
        "States": {
            "AwaitWorker": {
                "Type": "Task", "Resource": activity_arn,
                "HeartbeatSeconds": _HEARTBEAT_S, "TimeoutSeconds": 600,
                "ResultPath": "$.answer",
                "Catch": [{"ErrorEquals": [_HEARTBEAT_ERROR], "ResultPath": "$.fault",
                           "Next": "Fallback"}],
                "End": True,
            },
            "Fallback": {"Type": "Pass", "End": True},
        },
    })

    # The abandoned worker: claimed, then silent past HeartbeatSeconds.
    silent_input = {"ticket": ctx.unique_name("t-"), "lines": [3, 1, 2]}
    silent_exec = _start(ctx, sfn, machine_arn, silent_input)
    silent_task = _claim(ctx, poller, activity_arn)
    handed = json.loads(silent_task["input"])
    assert handed == silent_input, f"the worker was handed {handed!r}, not the state input"
    silent = _settle(ctx, sfn, silent_exec)
    assert silent["status"] == "SUCCEEDED", (
        f"a caught heartbeat timeout must let the execution succeed; got {silent['status']!r} "
        f"error={silent.get('error')!r}"
    )
    out = json.loads(silent["output"])
    assert {k: out.get(k) for k in silent_input} == silent_input, (
        f"the catcher's ResultPath must keep the original input beside the error; output {out!r}"
    )
    assert "answer" not in out, f"a timed-out task must write no task result; output {out!r}"
    assert out.get("fault") == {"Error": _RECORDED_ERROR, "Cause": ""}, (
        f"$.fault must record Error {_RECORDED_ERROR!r} with an empty Cause; got {out.get('fault')!r}"
    )

    events = _history(sfn, silent_exec)
    timed_out = [e for e in events if e["type"] == "ActivityTimedOut"]
    assert len(timed_out) == 1, (
        f"history must record one ActivityTimedOut; types were {[e['type'] for e in events]!r}"
    )
    assert timed_out[0]["activityTimedOutEventDetails"].get("error") == _RECORDED_ERROR, (
        f"ActivityTimedOut names {timed_out[0]['activityTimedOutEventDetails']!r}"
    )
    entered = [e["stateEnteredEventDetails"]["name"] for e in events
               if e["type"].endswith("StateEntered")]
    assert entered == ["AwaitWorker", "Fallback"], f"states entered were {entered!r}"

    late_code, late_message = _refusal(lambda: sfn.send_task_success(
        taskToken=silent_task["taskToken"], output=json.dumps({"late": 1})))
    assert late_code == "TaskTimedOut", f"a late answer on the lapsed token gave {late_code!r}"
    activity_name = activity_arn.rsplit(":", 1)[-1]
    assert (late_message.startswith("Task Timed Out: 'arn:")
            and late_message.endswith(f":activity:{activity_name}'")), (
        f"the lapsed-token refusal must say Task Timed Out and name the activity; got {late_message!r}"
    )

    # The legal neighbour: the same machine, a worker that heartbeats and answers in time.
    live_input = {"ticket": ctx.unique_name("t-"), "lines": [9]}
    live_exec = _start(ctx, sfn, machine_arn, live_input)
    live_task = _claim(ctx, poller, activity_arn)
    sfn.send_task_heartbeat(taskToken=live_task["taskToken"])
    sfn.send_task_success(taskToken=live_task["taskToken"],
                          output=json.dumps({"packed": live_input["ticket"]}))
    live = _settle(ctx, sfn, live_exec)
    assert live["status"] == "SUCCEEDED", f"the answered task ended {live['status']!r}"
    live_out = json.loads(live["output"])
    assert live_out == {**live_input, "answer": {"packed": live_input["ticket"]}}, (
        f"an answered task must write its result at $.answer and skip the catcher; got {live_out!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
