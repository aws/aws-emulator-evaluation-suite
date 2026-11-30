"""inline-map-heartbeat-timeout-catcher-catches-silent-iteration-worker."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inline-map-heartbeat-timeout-catcher-catches-silent-iteration-worker"
GROUP = "activities"
SERVICES = ["stepfunctions"]

_HEARTBEAT_S = 3
_TASK_TIMEOUT_S = 120


def _definition(activity_arn: str) -> dict:
    return {
        "StartAt": "Pack",
        "States": {
            "Pack": {
                "Type": "Map",
                "ItemsPath": "$.parcels",
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Worker",
                    "States": {"Worker": {
                        "Type": "Task", "Resource": activity_arn,
                        "HeartbeatSeconds": _HEARTBEAT_S, "TimeoutSeconds": _TASK_TIMEOUT_S,
                        "End": True,
                    }},
                },
                "ResultPath": "$.packed",
                "Catch": [
                    {"ErrorEquals": ["States.HeartbeatTimeout"], "ResultPath": "$.fault",
                     "Next": "Silent"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.fault", "Next": "Other"},
                ],
                "End": True,
            },
            "Silent": {"Type": "Pass", "Result": "heartbeat", "ResultPath": "$.via", "End": True},
            "Other": {"Type": "Pass", "Result": "other", "ResultPath": "$.via", "End": True},
        },
    }


def _code_and_message(call):
    """(code, message) of the refusal ``call`` raises; an unexpected success raises."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _quiet(call, code: str) -> bool:
    """Run ``call``; True when it raised ``code`` (already gone), other errors propagate."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _provision(ctx, sfn):
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-hb-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    activity = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-hb-act-"),
                                   tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: sfn.delete_activity(activityArn=activity),
                                  "ActivityDoesNotExist"))

    name = ctx.unique_name("sim2real-sfn-hb-")
    machine = None
    for attempt in range(8):
        try:
            machine = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(_definition(activity)),
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            # IAM propagation of the role created just above.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 8))

    def _drop_machine():
        if _quiet(lambda: sfn.delete_state_machine(stateMachineArn=machine),
                  "StateMachineDoesNotExist"):
            return
        # With no open execution, DELETING means the delete is final.
        for _ in range(15):
            try:
                if sfn.describe_state_machine(stateMachineArn=machine)["status"] == "DELETING":
                    return
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                    return
                raise
            time.sleep(1)
        raise AssertionError("the state machine is still listed after its delete")

    ctx.on_cleanup(_drop_machine)
    return activity, machine


def _start(ctx, sfn, machine, parcels) -> str:
    arn = sfn.start_execution(stateMachineArn=machine,
                              input=json.dumps({"parcels": parcels}))["executionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_if_running(sfn, a))
    return arn


def _stop_if_running(sfn, arn):
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _claim(sfn, activity, worker) -> dict:
    task = sfn.get_activity_task(activityArn=activity, workerName=worker)
    assert task.get("taskToken"), f"the worker {worker!r} received no activity task: {task!r}"
    return task


def _settle(ctx, sfn, arn) -> dict:
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("the execution never reached a terminal status")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An inline Map iteration whose claimed activity sends no heartbeat fails the Map, and the
    Map's States.HeartbeatTimeout catcher catches it; a worker that answers fills the Map's result.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    # get_activity_task long-polls for up to 60 s, so the read timeout must outlast it.
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    activity, machine = _provision(ctx, sfn)

    answered = _start(ctx, sfn, machine, ["parcel-a"])
    task = _claim(sfn, activity, "answering-worker")
    assert json.loads(task["input"]) == "parcel-a", (
        f"the iteration handed the worker {task['input']!r}, expected the item 'parcel-a'"
    )
    sfn.send_task_success(taskToken=task["taskToken"], output=json.dumps({"box": "parcel-a"}))
    done = _settle(ctx, sfn, answered)
    assert done["status"] == "SUCCEEDED", (
        f"the answered Map execution ended {done['status']!r} ({done.get('error')!r})"
    )
    out = json.loads(done["output"])
    assert out.get("packed") == [{"box": "parcel-a"}] and "via" not in out, (
        f"the answered Map produced {out!r}, expected packed == [{{'box': 'parcel-a'}}] "
        f"and no catcher route"
    )

    silent = _start(ctx, sfn, machine, ["parcel-b"])
    lost = _claim(sfn, activity, "silent-worker")
    caught = _settle(ctx, sfn, silent)
    assert caught["status"] == "SUCCEEDED", (
        f"the silent iteration's execution ended {caught['status']!r} "
        f"({caught.get('error')!r}); the Map's catcher should have handled it"
    )
    out = json.loads(caught["output"])
    assert out.get("via") == "heartbeat", (
        f"the lapsed heartbeat was routed to {out.get('via')!r}, expected the "
        f"States.HeartbeatTimeout catcher listed first"
    )
    assert (out.get("fault") or {}).get("Error") == "States.Timeout", (
        f"the caught fault reads {out.get('fault')!r}, expected Error States.Timeout"
    )
    assert "packed" not in out, f"a caught Map still wrote its ResultPath: {out!r}"

    expected = ("TaskTimedOut", f"Task Timed Out: '{activity}'")
    got = _code_and_message(lambda: sfn.send_task_success(
        taskToken=lost["taskToken"], output=json.dumps({"box": "late"})))
    assert got == expected, (
        f"answering the heartbeat-expired token gave code {got[0]!r}, expected TaskTimedOut "
        f"with the message naming the activity (message matched: {got[1] == expected[1]!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
