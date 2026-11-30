"""map-iteration-failure-is-reported-at-its-index-and-caught."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-iteration-failure-is-reported-at-its-index-and-caught"
GROUP = "map-errors"
SERVICES = ["stepfunctions"]

_MAP = "Inspect"
_ERROR = "Order.TooLarge"
_CAUSE = "quantity above the per-order limit"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _execution_role(ctx) -> str:
    """A role Step Functions may assume; Pass, Choice, Fail and Map states need no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-mapfail-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create the state machine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-mapfail-")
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
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return arn


def _run_to_end(ctx, sfn, machine_arn: str, payload: dict) -> tuple[dict, list]:
    """Start one execution, poll it to a terminal status, and return it with its full history."""
    exec_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                   input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + min(120.0, ctx.time_left() - 30)
    while True:
        described = sfn.describe_execution(executionArn=exec_arn)
        if described["status"] != "RUNNING":
            break
        assert time.monotonic() < deadline, f"execution still RUNNING: {described!r}"
        time.sleep(1)
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        events.extend(page["events"])
    return described, events


def _iteration_indexes(events: list, kind: str) -> list:
    key = kind[0].lower() + kind[1:] + "EventDetails"
    return sorted(e[key]["index"] for e in events if e["type"] == kind)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An inline Map iteration ending in a Fail state is reported as MapIterationFailed at its own
    index, the iteration before it still succeeds, and the Map's Catch receives the Fail's error."""
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)
    definition = {
        "StartAt": _MAP,
        "States": {
            _MAP: {
                "Type": "Map", "ItemsPath": "$.orders", "MaxConcurrency": 1,
                "Iterator": {
                    "StartAt": "Gate",
                    "States": {
                        "Gate": {"Type": "Choice", "Default": "Accept", "Choices": [
                            {"Variable": "$.qty", "NumericGreaterThan": 10, "Next": "Refuse"}]},
                        "Refuse": {"Type": "Fail", "Error": _ERROR, "Cause": _CAUSE},
                        "Accept": {"Type": "Pass", "Parameters": {"sku.$": "$.sku", "ok": True},
                                   "End": True},
                    },
                },
                "Catch": [{"ErrorEquals": [_ERROR], "ResultPath": "$.failure",
                           "Next": "Escalate"}],
                "Next": "Settled",
            },
            "Escalate": {"Type": "Pass", "End": True},
            "Settled": {"Type": "Pass", "End": True},
        },
    }
    machine = _create_machine(ctx, sfn, definition, role_arn)

    # Control: every order within the limit, so every iteration succeeds.
    clean_orders = [{"sku": "alpha", "qty": 1}, {"sku": "bravo", "qty": 2}]
    clean, clean_events = _run_to_end(ctx, sfn, machine, {"orders": clean_orders})
    assert clean["status"] == "SUCCEEDED", f"control execution ended {clean!r}"
    assert json.loads(clean["output"]) == [{"sku": "alpha", "ok": True},
                                           {"sku": "bravo", "ok": True}], (
        f"control Map output was {clean['output']!r}"
    )
    assert _iteration_indexes(clean_events, "MapIterationSucceeded") == [0, 1], (
        f"control history types: {[e['type'] for e in clean_events]!r}"
    )
    assert _iteration_indexes(clean_events, "MapIterationFailed") == [], (
        f"a control iteration was reported failed: {[e['type'] for e in clean_events]!r}"
    )

    # The second of three orders is over the limit; with MaxConcurrency 1 the first has finished.
    orders = [{"sku": "alpha", "qty": 1}, {"sku": "bravo", "qty": 50}, {"sku": "charlie", "qty": 3}]
    final, events = _run_to_end(ctx, sfn, machine, {"orders": orders})
    types = [e["type"] for e in events]
    assert final["status"] == "SUCCEEDED", (
        f"the caught Map failure should let the execution succeed, got {final['status']!r} "
        f"error={final.get('error')!r} cause={final.get('cause')!r}"
    )
    assert json.loads(final["output"]) == {
        "orders": orders, "failure": {"Error": _ERROR, "Cause": _CAUSE},
    }, f"the Catch output was {final['output']!r}"

    failed = [e for e in events if e["type"] == "MapIterationFailed"]
    assert len(failed) == 1, f"expected one MapIterationFailed event, history types: {types!r}"
    assert failed[0]["mapIterationFailedEventDetails"] == {"name": _MAP, "index": 1}, (
        f"MapIterationFailed details were {failed[0]['mapIterationFailedEventDetails']!r}"
    )
    by_id = {e["id"]: e for e in events}
    cause_event = by_id.get(failed[0]["previousEventId"], {})
    assert cause_event.get("type") == "FailStateEntered", (
        f"MapIterationFailed follows {cause_event.get('type')!r}, expected the Fail state's entry"
    )
    assert _iteration_indexes(events, "MapIterationSucceeded") == [0], (
        f"only the first order's iteration should succeed; history types: {types!r}"
    )
    assert "MapStateFailed" in types and "MapStateSucceeded" not in types, (
        f"the Map state must be reported failed, not succeeded: {types!r}"
    )
    entered = [e["stateEnteredEventDetails"]["name"] for e in events
               if "stateEnteredEventDetails" in e]
    assert "Escalate" in entered and "Settled" not in entered, (
        f"the Catch target must run instead of the Map's Next; states entered: {entered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
