"""map-iteration-missing-parameters-path-fails-states-runtime-past-map-catch-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-iteration-missing-parameters-path-fails-states-runtime-past-map-catch-rejected"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_HANDLERS = {"OnPathFailure": "States.ParameterPathFailure", "OnAny": "States.ALL"}
_HELD = "Parcel.Held"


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
    """Each iteration fails an item marked held with a named error, else reshapes it through a
    Parameters path to $.code."""
    states = {
        "Reshape": {
            "Type": "Map", "ItemsPath": "$.parcels", "MaxConcurrency": 1,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "INLINE"},
                "StartAt": "Sort",
                "States": {
                    "Sort": {
                        "Type": "Choice",
                        "Choices": [{"Variable": "$.held", "IsPresent": True, "Next": "Hold"}],
                        "Default": "Label",
                    },
                    "Hold": {"Type": "Fail", "Error": _HELD, "Cause": "parcel held"},
                    "Label": {"Type": "Pass", "Parameters": {"label.$": "$.code"}, "End": True},
                },
            },
            "ResultPath": "$.labels",
            "Catch": [{"ErrorEquals": [err], "ResultPath": "$.caught", "Next": name}
                      for name, err in _HANDLERS.items()],
            "End": True,
        }
    }
    for name in _HANDLERS:
        states[name] = {"Type": "Pass", "End": True}
    return {"StartAt": "Reshape", "States": states}


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mappath-role-")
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
    name = ctx.unique_name("sim2real-mappath-sm-")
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


def _entered(sfn, execution_arn: str) -> list[str]:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [e["stateEnteredEventDetails"]["name"] for page in pages for e in page["events"]
            if e["type"].endswith("StateEntered")]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Parameters path missing from a Map item fails the execution as States.Runtime, which
    neither a States.ParameterPathFailure nor a States.ALL catcher on the Map catches, though
    States.ALL catches a Fail-state error from an iteration; items that carry the path complete."""
    sfn = ctx.client("stepfunctions")
    machine_arn = _make_machine(ctx, sfn, _make_role(ctx))

    complete = {"parcels": [{"code": "p-17"}, {"code": "p-4"}]}
    _, ok = _execute(ctx, sfn, machine_arn, complete)
    assert ok["status"] == "SUCCEEDED", (
        f"items that carry $.code must be reshaped; got {ok['status']!r} error={ok.get('error')!r}"
    )
    ok_out = json.loads(ok["output"])
    assert ok_out == {**complete, "labels": [{"label": "p-17"}, {"label": "p-4"}]}, (
        f"the Map must collect one label per item in order; got {ok_out!r}"
    )

    # The control: an iteration error the Map's catchers can handle reaches States.ALL.
    held = {"parcels": [{"code": "p-17"}, {"held": True}]}
    held_arn, caught = _execute(ctx, sfn, machine_arn, held)
    assert caught["status"] == "SUCCEEDED", (
        f"a Fail-state error in an iteration must be caught by the Map's States.ALL catcher; got "
        f"{caught['status']!r} error={caught.get('error')!r}"
    )
    caught_out = json.loads(caught["output"])
    assert caught_out == {**held, "caught": {"Error": _HELD, "Cause": "parcel held"}}, (
        f"States.ALL must record the iteration's error and cause at $.caught; got {caught_out!r}"
    )
    held_entered = _entered(sfn, held_arn)
    assert sorted(set(held_entered) & set(_HANDLERS)) == ["OnAny"], (
        f"the iteration's error must reach only the States.ALL catcher; entered {held_entered!r}"
    )

    gap = {"parcels": [{"code": "p-17"}, {"weight": 3}]}
    gap_arn, failed = _execute(ctx, sfn, machine_arn, gap)
    assert failed["status"] == "FAILED", (
        f"a missing Parameters path must fail the execution past every Map catcher; got "
        f"{failed['status']!r} output={failed.get('output')!r}"
    )
    assert failed.get("error") == "States.Runtime", (
        f"a missing Parameters path is reported as States.Runtime; got {failed.get('error')!r}"
    )
    assert "'$.code'" in (failed.get("cause") or ""), (
        f"the cause must name the missing path '$.code'; got {failed.get('cause')!r}"
    )
    entered = _entered(sfn, gap_arn)
    handled = sorted(set(entered) & set(_HANDLERS))
    assert handled == [], f"no catcher state may be entered; history entered {handled!r}"
    assert entered.count("Reshape") == 1, f"the Map must be entered once; entered {entered!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
