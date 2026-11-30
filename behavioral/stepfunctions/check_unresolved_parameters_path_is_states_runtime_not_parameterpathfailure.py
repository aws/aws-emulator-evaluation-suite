"""unresolved-parameters-path-is-states-runtime-not-parameterpathfailure."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unresolved-parameters-path-is-states-runtime-not-parameterpathfailure"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_PATH = "$.order.sku"


def _quiet_missing(fn, *codes: str):
    """A teardown calling ``fn`` that treats only ``codes`` as the resource already gone."""

    def teardown() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return teardown


def _wait_cap(ctx, ceiling_s: float) -> float:
    remaining = ctx.time_left()
    return ceiling_s if remaining is None else max(5.0, min(ceiling_s, remaining - 30.0))


def _definition(activity_arn: str) -> str:
    return json.dumps(
        {
            "StartAt": "Reserve",
            "States": {
                "Reserve": {
                    "Type": "Task",
                    "Resource": activity_arn,
                    "TimeoutSeconds": 120,
                    "Parameters": {"sku.$": _PATH, "kind": "reserve"},
                    "ResultPath": "$.reserved",
                    "Catch": [
                        {
                            "ErrorEquals": ["States.ParameterPathFailure"],
                            "ResultPath": "$.problem",
                            "Next": "Fallback",
                        }
                    ],
                    "Next": "Reserved",
                },
                "Reserved": {"Type": "Pass", "End": True},
                "Fallback": {"Type": "Pass", "End": True},
            },
        }
    )


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-pathcatch-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _retire(sfn, arn: str) -> None:
    """Delete the idle state machine and return once it reads DELETING or is gone."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(20):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        time.sleep(1.0)
    raise AssertionError(f"state machine still {status!r} 20s after DeleteStateMachine")


def _state_machine(ctx, sfn, role_arn: str, definition: str) -> str:
    """Create it, retrying only while IAM has not yet propagated the role's trust (10 tries)."""
    name = ctx.unique_name("sim2real-sfn-pathcatch-")
    tries = 0
    while True:
        tries += 1
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=definition,
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or tries >= 10:
                raise
            time.sleep(min(10.0, 2.0 * tries))
    ctx.on_cleanup(lambda a=arn: _retire(sfn, a))
    return arn


def _begin(ctx, sfn, machine: str, payload: dict) -> str:
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]

    def halt() -> None:
        if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=arn)

    ctx.on_cleanup(halt)
    return arn


def _terminal(ctx, sfn, arn: str) -> dict:
    give_up = time.monotonic() + _wait_cap(ctx, 120.0)
    while True:
        out = sfn.describe_execution(executionArn=arn)
        if out["status"] != "RUNNING":
            return out
        if time.monotonic() > give_up:
            raise AssertionError(f"execution did not leave RUNNING in time: {out['status']!r}")
        time.sleep(1.5)


def _events(sfn, arn: str) -> list:
    paginator = sfn.get_paginator("get_execution_history")
    return [e for page in paginator.paginate(executionArn=arn) for e in page["events"]]


def _passes(events: list) -> list:
    entered = [e for e in events if e["type"] == "PassStateEntered"]
    return [e["stateEnteredEventDetails"]["name"] for e in entered]


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A Task whose Parameters name a path absent from its input fails the execution with
    States.Runtime before any work is scheduled, past a Catch naming States.ParameterPathFailure.
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    poller = ctx.client("stepfunctions", config=Config(read_timeout=75))

    activity = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-reserve-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(
        _quiet_missing(lambda: sfn.delete_activity(activityArn=activity), "ActivityDoesNotExist")
    )
    machine = _state_machine(ctx, sfn, _execution_role(ctx), _definition(activity))

    # Legal neighbour: the path resolves, so the activity receives the built parameters.
    good = _begin(ctx, sfn, machine, {"order": {"sku": "A-17"}})
    task = poller.get_activity_task(activityArn=activity, workerName="reserver")
    assert task.get("taskToken"), f"no activity task for the resolvable input: {task!r}"
    received = json.loads(task["input"])
    assert received == {"sku": "A-17", "kind": "reserve"}, f"activity input was {received!r}"
    poller.send_task_success(taskToken=task["taskToken"], output=json.dumps({"held": 1}))
    done = _terminal(ctx, sfn, good)
    assert done["status"] == "SUCCEEDED", f"resolvable input ended {done['status']!r}"
    assert json.loads(done["output"]) == {"order": {"sku": "A-17"}, "reserved": {"held": 1}}, (
        f"resolvable input output was {done['output']!r}"
    )
    assert _passes(_events(sfn, good)) == ["Reserved"]

    # The path is missing: the execution fails with States.Runtime, which the catcher does not take.
    bad = _begin(ctx, sfn, machine, {"order": {"qty": 2}})
    failed = _terminal(ctx, sfn, bad)
    assert failed["status"] == "FAILED", (
        f"unresolved Parameters path ended {failed['status']!r},"
        f" output {failed.get('output')!r}"
    )
    assert failed["error"] == "States.Runtime", f"execution error was {failed['error']!r}"
    assert _PATH in failed.get("cause", ""), (
        f"execution cause does not name the unresolved path: {failed.get('cause')!r}"
    )
    events = _events(sfn, bad)
    kinds = [e["type"] for e in events]
    assert "ActivityScheduled" not in kinds, f"the activity was scheduled anyway: {kinds!r}"
    assert _passes(events) == [], f"failed execution entered Pass states {_passes(events)!r}"
    ends = [e["executionFailedEventDetails"] for e in events if e["type"] == "ExecutionFailed"]
    assert len(ends) == 1 and ends[0]["error"] == "States.Runtime", (
        f"ExecutionFailed details were {ends!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
