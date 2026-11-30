"""map-iteration-parameters-over-payload-quota-escape-named-data-limit-catch-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-iteration-parameters-over-payload-quota-escape-named-data-limit-catch-rejected"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
# The fixed, non-adjustable state input and output quota, in UTF-8 bytes.
_PAYLOAD_QUOTA = 262144

_DEFINITION = {
    "Comment": "An inline Map whose iterations each pass their string twice through Parameters",
    "StartAt": "Expand",
    "States": {
        "Expand": {
            "Type": "Map",
            "QueryLanguage": "JSONata",
            "Items": "{% $states.input.items %}",
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "INLINE"},
                "StartAt": "Fill",
                "States": {
                    "Fill": {"Type": "Pass", "Parameters": {"a.$": "$.s", "b.$": "$.s"},
                             "End": True},
                },
            },
            "Output": {
                "count": "{% $count($states.result) %}",
                "total": "{% $sum($states.result.($length(a) + $length(b))) %}",
            },
            "Catch": [
                {"ErrorEquals": ["States.DataLimitExceeded"],
                 "Output": {"handled": "{% $states.errorOutput %}"},
                 "Next": "LimitHandled"},
                {"ErrorEquals": ["States.ALL"], "Output": {"other": "{% $states.errorOutput %}"},
                 "Next": "Fallback"},
            ],
            "Next": "Done",
        },
        "LimitHandled": {"Type": "Pass", "End": True},
        "Fallback": {"Type": "Pass", "End": True},
        "Done": {"Type": "Pass", "End": True},
    },
}


def _budget_s(ctx, cap: float, floor: float = 10.0) -> float:
    """A wait bound that fits what is left of the check's budget, never below ``floor``."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(floor, min(cap, left - 20.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx) -> str:
    """An execution role with no permissions: Map and Pass states call nothing."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-dl-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Description="sim2real state machine execution role",
        Tags=[{"Key": "sim2real", "Value": CHECK[:200]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _delete_machine(sfn, arn: str, budget_s: float, *, settle_on_deleting: bool) -> None:
    """Delete the machine and wait until it is gone, so its role outlives it.

    With ``settle_on_deleting`` a machine still DELETING when the bound ends is accepted.
    """
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            # Every execution is terminal by now, so the role is no longer in use.
            if settle_on_deleting and status == "DELETING":
                return
            raise AssertionError(
                f"state machine still {status!r} {budget_s:.0f}s after its delete"
            )
        time.sleep(2)


def _make_machine(ctx, sfn, role_arn: str) -> str:
    """Create the machine, retrying only while the new role's trust is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-dl-")
    delay = 2.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": "data-limit"}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
            continue
        ctx.on_cleanup(lambda a=arn: _delete_machine(
            sfn, a, _budget_s(ctx, 45.0, floor=5.0), settle_on_deleting=True))
        return arn
    raise AssertionError("unreachable: the create loop either returns or raises")


def _refusal(call) -> tuple:
    """The ``(code, message)`` ``call`` is refused with; an acceptance raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="cleanup")


def _execute(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution and poll it to a terminal status."""
    arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("run-"), input=json.dumps(payload),
    )["executionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _stop_if_running(sfn, a), "ExecutionDoesNotExist"))
    bound = _budget_s(ctx, 120.0)
    deadline = time.monotonic() + bound
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} after {bound:.0f}s")
        time.sleep(1)



def _events(sfn, execution_arn: str) -> list:
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn):
        events.extend(page["events"])
    return events


def _entered(events: list) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in events
            if "stateEnteredEventDetails" in e]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Parameters over the 262,144-byte payload quota in a Map iteration fail the execution with
    States.DataLimitExceeded, bypassing the Map's catcher that names it; an iteration just
    under the quota succeeds and its whole output reaches the Map's result.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/service-quotas.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _make_machine(ctx, sfn, _make_role(ctx))
    # Each iteration outputs its string twice: about 2n bytes against the quota.
    under, over = (_PAYLOAD_QUOTA - 4096) // 2, (_PAYLOAD_QUOTA + 4096) // 2
    small = {"s": "y" * 16}

    ok = _execute(ctx, sfn, machine, {"items": [small, {"s": "x" * under}]})
    assert ok["status"] == "SUCCEEDED", (
        f"iterations under the quota must succeed, got {ok['status']!r} "
        f"error={ok.get('error')!r} cause={ok.get('cause')!r}"
    )
    assert json.loads(ok["output"]) == {"count": 2, "total": 2 * (16 + under)}, (
        f"the Map result must hold both iteration outputs whole, got {ok.get('output')!r}"
    )
    assert _entered(_events(sfn, ok["executionArn"]))[-1] == "Done", (
        "the control must leave the Map through its Next"
    )

    bad = _execute(ctx, sfn, machine, {"items": [small, {"s": "x" * over}]})
    assert bad["status"] == "FAILED", (
        f"an iteration whose Parameters pass the quota must fail the execution despite the "
        f"Map's named catcher, got {bad['status']!r} output={(bad.get('output') or '')[:300]!r}"
    )
    assert bad.get("error") == "States.DataLimitExceeded", (
        f"the execution must fail with States.DataLimitExceeded, got {bad.get('error')!r}"
    )
    assert "'Fill'" in (bad.get("cause") or ""), (
        f"the cause must name the iteration state 'Fill', got {bad.get('cause')!r}"
    )
    events = _events(sfn, bad["executionArn"])
    path = _entered(events)
    assert path == ["Expand", "Fill", "Fill"], (
        f"no catcher or Next may run after the oversized iteration, entered {path!r}"
    )
    types = [e["type"] for e in events]
    assert types[-1] == "ExecutionFailed" and types[-2] == "PassStateEntered", (
        f"the execution must fail straight from the oversized iteration state, "
        f"saw {types[-4:]!r}"
    )
    assert not {"MapIterationFailed", "MapStateFailed", "MapStateExited"} & set(types), (
        f"the failure must bypass the Map's own failure handling, saw {sorted(set(types))!r}"
    )

    _delete_machine(sfn, machine, _budget_s(ctx, 240.0), settle_on_deleting=False)
    got = _refusal(lambda: sfn.describe_state_machine(stateMachineArn=machine))
    assert got == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{machine}'"), (
        f"reading the deleted machine must be refused as not found, got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
