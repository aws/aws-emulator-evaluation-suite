"""map-catch-selects-lambda-service-exception-by-exact-name."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-catch-selects-lambda-service-exception-by-exact-name"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_RAISED = "Lambda.ServiceException"
_CAUSE = "item reported a transient service exception"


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


def _iteration() -> dict:
    """Each item either passes its sku through or raises the service exception by name."""
    return {
        "ProcessorConfig": {"Mode": "INLINE"},
        "StartAt": "Inspect",
        "States": {
            "Inspect": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.health", "StringEquals": "down", "Next": "Raise"}],
                "Default": "Keep",
            },
            "Keep": {"Type": "Pass", "Parameters": {"sku.$": "$.sku"}, "End": True},
            "Raise": {"Type": "Fail", "Error": _RAISED, "Cause": _CAUSE},
        },
    }


def _machine_definition(catch_names: list[str]) -> dict:
    states = {
        "FanOut": {
            "Type": "Map", "ItemsPath": "$.batch", "MaxConcurrency": 1,
            "ItemProcessor": _iteration(), "ResultPath": "$.processed",
            "Catch": [{"ErrorEquals": [n], "ResultPath": "$.caught", "Next": f"Route{i}"}
                      for i, n in enumerate(catch_names)],
            "End": True,
        }
    }
    for i, n in enumerate(catch_names):
        states[f"Route{i}"] = {"Type": "Pass", "Result": n, "ResultPath": "$.route", "End": True}
    return {"StartAt": "FanOut", "States": states}


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mapname-role-")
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
    name = ctx.unique_name("sim2real-mapname-sm-")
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


def _execute(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))["executionArn"]

    def stop_if_running(a=arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(stop_if_running)
    deadline = time.monotonic() + _window(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after its wait: {desc['status']!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Lambda.ServiceException raised in a Map iteration is caught by the Map catcher naming it
    exactly, past a lowercase spelling and a sibling Lambda name; with no such catcher it fails
    the execution under that name."""
    sfn = ctx.client("stepfunctions")
    role_arn = _make_role(ctx)
    picky = _make_machine(ctx, sfn, role_arn, _machine_definition(
        ["lambda.serviceexception", "Lambda.SdkClientException", _RAISED]))
    sibling_only = _make_machine(ctx, sfn, role_arn, _machine_definition(
        ["Lambda.SdkClientException"]))

    healthy = {"batch": [{"sku": "a-1", "health": "up"}, {"sku": "b-2", "health": "up"}]}
    ok = _execute(ctx, sfn, picky, healthy)
    assert ok["status"] == "SUCCEEDED", f"a healthy batch ended {ok['status']!r}"
    ok_out = json.loads(ok["output"])
    assert ok_out == {**healthy, "processed": [{"sku": "a-1"}, {"sku": "b-2"}]}, (
        f"a healthy batch must collect each item's result and enter no catcher; got {ok_out!r}"
    )

    faulty = {"batch": [{"sku": "a-1", "health": "up"}, {"sku": "c-3", "health": "down"}]}
    caught = _execute(ctx, sfn, picky, faulty)
    assert caught["status"] == "SUCCEEDED", (
        f"the exact-name catcher must catch the iteration's error; got {caught['status']!r} "
        f"error={caught.get('error')!r}"
    )
    out = json.loads(caught["output"])
    assert out.get("route") == _RAISED, (
        f"the catcher spelled exactly {_RAISED!r} must win; route was {out.get('route')!r}"
    )
    assert out.get("caught") == {"Error": _RAISED, "Cause": _CAUSE}, (
        f"$.caught must carry the iteration's Error and Cause; got {out.get('caught')!r}"
    )
    assert "processed" not in out and out.get("batch") == faulty["batch"], (
        f"a caught Map writes no results and keeps its input; got {out!r}"
    )

    uncaught = _execute(ctx, sfn, sibling_only, faulty)
    assert uncaught["status"] == "FAILED", (
        f"a catcher naming only Lambda.SdkClientException must not catch {_RAISED!r}; "
        f"got {uncaught['status']!r}"
    )
    assert (uncaught.get("error"), uncaught.get("cause")) == (_RAISED, _CAUSE), (
        f"the uncaught execution must fail with the iteration's error and cause; got "
        f"{(uncaught.get('error'), uncaught.get('cause'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
