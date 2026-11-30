"""map-iteration-states-runtime-escapes-map-retry-and-catch-naming-it-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-iteration-states-runtime-escapes-map-retry-and-catch-naming-it-rejected"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_RUNTIME = "States.Runtime"
_FAULT = "Sensor.Fault"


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


def _definition() -> dict:
    """Each iteration fails an item flagged faulty, else narrows it to $.reading; the Map retries
    both States.Runtime and the faulty-item error, and catches States.Runtime by name."""
    return {
        "StartAt": "Sweep",
        "States": {
            "Sweep": {
                "Type": "Map", "ItemsPath": "$.sensors", "MaxConcurrency": 1,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Inspect",
                    "States": {
                        "Inspect": {
                            "Type": "Choice",
                            "Choices": [{"Variable": "$.fault", "IsPresent": True,
                                         "Next": "Faulty"}],
                            "Default": "Narrow",
                        },
                        "Faulty": {"Type": "Fail", "Error": _FAULT, "Cause": "sensor flagged"},
                        "Narrow": {"Type": "Pass", "InputPath": "$.reading", "End": True},
                    },
                },
                "ResultPath": "$.readings",
                "Retry": [{"ErrorEquals": [_RUNTIME, _FAULT], "IntervalSeconds": 1,
                           "MaxAttempts": 2, "BackoffRate": 1.0}],
                "Catch": [
                    {"ErrorEquals": [_RUNTIME], "ResultPath": "$.caught", "Next": "RuntimeHandler"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.caught", "Next": "AnyHandler"},
                ],
                "End": True,
            },
            "RuntimeHandler": {"Type": "Pass", "End": True},
            "AnyHandler": {"Type": "Pass", "End": True},
        },
    }


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mapruntime-role-")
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


def _make_machine(ctx, sfn, role_arn: str) -> str:
    """Create the machine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-mapruntime-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_definition()), roleArn=role_arn,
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


def _execute(ctx, sfn, machine_arn: str, payload: dict) -> tuple[str, dict]:
    arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))["executionArn"]

    def stop_if_running(a=arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(stop_if_running)
    deadline = time.monotonic() + _window(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after its wait: {desc['status']!r}")
        time.sleep(2.0)


def _events(sfn, execution_arn: str) -> list[dict]:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [e for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.Runtime raised inside a Map iteration fails the execution even though the Map's
    Retry and Catch name it, and no handler is entered; a Fail-state error the same Retry names
    still reaches the States.ALL handler, and items whose InputPath resolves complete the Map."""
    sfn = ctx.client("stepfunctions")
    machine_arn = _make_machine(ctx, sfn, _make_role(ctx))

    good = {"sensors": [{"reading": {"c": 21}}, {"reading": {"c": 19}}]}
    _, ok = _execute(ctx, sfn, machine_arn, good)
    assert ok["status"] == "SUCCEEDED", (
        f"items whose InputPath resolves must complete; got {ok['status']!r} {ok.get('error')!r}"
    )
    ok_out = json.loads(ok["output"])
    assert ok_out == {**good, "readings": [{"c": 21}, {"c": 19}]}, (
        f"the Map must collect each narrowed reading in order; got {ok_out!r}"
    )

    # The control: an iteration error the same Retry names, still failing, reaches States.ALL.
    flagged = {"sensors": [{"reading": {"c": 21}}, {"fault": True}]}
    flagged_arn, caught = _execute(ctx, sfn, machine_arn, flagged)
    assert caught["status"] == "SUCCEEDED", (
        f"a retried then caught Fail-state error must let the execution succeed; got "
        f"{caught['status']!r} {caught.get('error')!r}"
    )
    caught_out = json.loads(caught["output"])
    assert caught_out.get("caught") == {"Error": _FAULT, "Cause": "sensor flagged"}, (
        f"States.ALL must record the Fail state's error at $.caught; got {caught_out!r}"
    )
    flagged_entered = [e["stateEnteredEventDetails"]["name"] for e in _events(sfn, flagged_arn)
                       if e["type"].endswith("StateEntered")]
    assert flagged_entered.count("AnyHandler") == 1 and "RuntimeHandler" not in flagged_entered, (
        f"the Fail state's error must reach only the States.ALL handler; entered {flagged_entered!r}"
    )

    bad = {"sensors": [{"reading": {"c": 21}}, {"status": "offline"}]}
    bad_arn, failed = _execute(ctx, sfn, machine_arn, bad)
    assert failed["status"] == "FAILED", (
        f"States.Runtime must fail the execution past the Map's catchers; got "
        f"{failed['status']!r} output={failed.get('output')!r}"
    )
    assert failed.get("error") == _RUNTIME, f"the execution failed with {failed.get('error')!r}"
    assert "'$.reading'" in (failed.get("cause") or ""), (
        f"the cause must name the unresolved path '$.reading'; got {failed.get('cause')!r}"
    )

    entered = [e["stateEnteredEventDetails"]["name"] for e in _events(sfn, bad_arn)
               if e["type"].endswith("StateEntered")]
    assert "RuntimeHandler" not in entered and "AnyHandler" not in entered, (
        f"no catcher state may be entered; history entered {entered!r}"
    )
    assert "Sweep" in entered, f"the Map must have been entered; history entered {entered!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
