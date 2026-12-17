"""intrinsic-string-to-json-in-map-item-selector-feeds-choice-rules."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-string-to-json-in-map-item-selector-feeds-choice-rules"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

# Each Map item is JSON text; ItemSelector decodes it so the Choice compares a real number.
_DEFINITION = {
    "StartAt": "PerRow",
    "States": {
        "PerRow": {
            "Type": "Map",
            "ItemsPath": "$.rows",
            "ItemSelector": {
                "order.$": "States.StringToJson($$.Map.Item.Value)",
                "slot.$": "$$.Map.Item.Index",
            },
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "INLINE"},
                "StartAt": "Size",
                "States": {
                    "Size": {
                        "Type": "Choice",
                        "Choices": [{"Variable": "$.order.qty", "NumericGreaterThan": 10,
                                     "Next": "Bulk"}],
                        "Default": "Unit",
                    },
                    "Bulk": {"Type": "Pass", "End": True,
                             "Parameters": {"lane": "bulk", "sku.$": "$.order.sku",
                                            "slot.$": "$.slot"}},
                    "Unit": {"Type": "Pass", "End": True,
                             "Parameters": {"lane": "unit", "sku.$": "$.order.sku",
                                            "slot.$": "$.slot"}},
                },
            },
            "ResultPath": "$.lanes",
            "End": True,
        },
    },
}


def _quiet(call, *gone_codes: str):
    """A teardown that treats only ``gone_codes`` as already deleted and raises on anything else."""

    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return undo


def _states_role(ctx, iam) -> str:
    """A Step Functions execution role with no permissions: Map, Choice and Pass need none."""
    name = ctx.unique_name("sim2real-sfn-isel-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _retire(sfn, machine: str) -> None:
    """Delete the machine, then read it until it is gone or DELETING, so its role outlives it."""
    _quiet(lambda: sfn.delete_state_machine(stateMachineArn=machine), "StateMachineDoesNotExist")()
    for _ in range(20):
        try:
            if sfn.describe_state_machine(stateMachineArn=machine)["status"] != "ACTIVE":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine still ACTIVE after 20 reads following its delete")


def _launch(ctx, sfn, role_arn: str) -> str:
    """CreateStateMachine, retried with backoff until IAM makes the new role assumable."""
    name = ctx.unique_name("sim2real-sfn-isel-")
    pause = 1.0
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
            continue
        ctx.on_cleanup(lambda m=machine: _retire(sfn, m))
        return machine
    raise AssertionError("CreateStateMachine never accepted the role")


def _stop_if_running(sfn, execution: str) -> None:
    if sfn.describe_execution(executionArn=execution)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution, error="sim2real.cleanup")


def _conclude(ctx, sfn, machine: str, payload: dict) -> dict:
    """Start one execution and read DescribeExecution until it leaves RUNNING."""
    execution = sfn.start_execution(stateMachineArn=machine, name=ctx.unique_name("x-"),
                                    input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(lambda e=execution: _stop_if_running(sfn, e))
    limit = max(20.0, min(120.0, (ctx.time_left() or 900.0) - 60.0))
    deadline = time.monotonic() + limit
    while True:
        desc = sfn.describe_execution(executionArn=execution)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {limit:.0f}s")
        time.sleep(1)


def _event_types(sfn, execution: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution)
    return [event["type"] for page in pages for event in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.StringToJson in a Map's ItemSelector decodes each item's JSON text per iteration, so
    a Choice inside the iteration compares the decoded number and routes each item by its value.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-itemselector.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _states_role(ctx, ctx.client("iam"))
    machine = _launch(ctx, sfn, role_arn)

    mark = ctx.unique_name("sku-")
    orders = [{"sku": f"{mark}-a", "qty": 3}, {"sku": f"{mark}-b", "qty": 40},
              {"sku": f"{mark}-c", "qty": 10}]
    rows = [json.dumps(order) for order in orders]

    done = _conclude(ctx, sfn, machine, {"rows": rows})
    assert done["status"] == "SUCCEEDED", (
        f"the Map over JSON text rows ended {done['status']!r}: error={done.get('error')!r} "
        f"cause={done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    want = [
        {"lane": "bulk" if order["qty"] > 10 else "unit", "sku": order["sku"], "slot": index}
        for index, order in enumerate(orders)
    ]
    assert out.get("lanes") == want, f"per-item lanes were {out.get('lanes')!r}, expected {want!r}"
    assert out.get("rows") == rows, f"the Map's ResultPath disturbed the input rows: {out!r}"

    history = _event_types(sfn, done["executionArn"])
    assert history.count("MapIterationSucceeded") == len(rows), (
        f"{history.count('MapIterationSucceeded')} iterations succeeded, expected {len(rows)}"
    )
    assert "MapIterationFailed" not in history, f"an iteration failed: {history!r}"
    assert history[-1] == "ExecutionSucceeded", f"history ends with {history[-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
