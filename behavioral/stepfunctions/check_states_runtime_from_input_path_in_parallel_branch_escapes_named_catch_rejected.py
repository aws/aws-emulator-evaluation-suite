"""states-runtime-from-input-path-in-parallel-branch-escapes-named-catch-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "states-runtime-from-input-path-in-parallel-branch-escapes-named-catch-rejected"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_HANDLERS = {"RuntimeHandled", "OtherHandled"}

_DEFINITION = {
    "Comment": "A Parallel whose single branch selects its input through InputPath",
    "StartAt": "Fanout",
    "States": {
        "Fanout": {
            "Type": "Parallel",
            "Branches": [{
                "StartAt": "Gate",
                "States": {
                    "Gate": {
                        "Type": "Choice",
                        "Choices": [{"Variable": "$.reject", "IsPresent": True,
                                     "Next": "Refuse"}],
                        "Default": "Pick",
                    },
                    "Refuse": {"Type": "Fail", "Error": "Order.Rejected",
                               "Cause": "refused by input"},
                    "Pick": {"Type": "Pass", "InputPath": "$.order", "End": True},
                },
            }],
            "Catch": [
                {"ErrorEquals": ["States.Runtime"], "ResultPath": "$.failure",
                 "Next": "RuntimeHandled"},
                {"ErrorEquals": ["States.ALL"], "ResultPath": "$.failure",
                 "Next": "OtherHandled"},
            ],
            "Next": "Finished",
        },
        "RuntimeHandled": {"Type": "Pass", "End": True},
        "OtherHandled": {"Type": "Pass", "End": True},
        "Finished": {"Type": "Pass", "End": True},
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
    """An execution role with no permissions: Pass, Choice, Fail and Parallel call nothing."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-rt-role-")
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
    name = ctx.unique_name("sim2real-sfn-rt-")
    delay = 2.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": "states-runtime"}],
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


def _entered(sfn, execution_arn: str) -> list:
    """Every state name entered, in history order."""
    names = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn):
        for event in page["events"]:
            details = event.get("stateEnteredEventDetails")
            if details:
                names.append(details["name"])
    return names


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An InputPath that selects nothing raises States.Runtime in a Parallel branch, which fails
    the execution although the Parallel names States.Runtime in its Catch; a Fail is caught.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _make_machine(ctx, sfn, _make_role(ctx))
    order = {"id": "o-17", "qty": 3}

    ok = _execute(ctx, sfn, machine, {"order": order})
    assert ok["status"] == "SUCCEEDED", (
        f"with $.order present the branch must succeed, got {ok['status']!r} "
        f"error={ok.get('error')!r}"
    )
    assert json.loads(ok["output"]) == [order], (
        f"the Parallel must output the branch's InputPath selection as a one-element array, "
        f"got {ok.get('output')!r}"
    )

    refused = _execute(ctx, sfn, machine, {"order": order, "reject": True})
    assert refused["status"] == "SUCCEEDED", (
        f"a branch Fail must be caught by the Parallel, got {refused['status']!r} "
        f"error={refused.get('error')!r}"
    )
    failure = json.loads(refused["output"]).get("failure")
    assert failure == {"Error": "Order.Rejected", "Cause": "refused by input"}, (
        f"the States.ALL catcher must record the branch's Fail at $.failure, got {failure!r}"
    )
    caught_path = _entered(sfn, refused["executionArn"])
    assert "OtherHandled" in caught_path and "RuntimeHandled" not in caught_path, (
        f"the branch Fail must route to the States.ALL catcher only, entered {caught_path!r}"
    )

    bad = _execute(ctx, sfn, machine, {"item": order})
    assert bad["status"] == "FAILED", (
        f"States.Runtime from the branch's InputPath must fail the execution despite the "
        f"Parallel's catchers, got {bad['status']!r} output={bad.get('output')!r}"
    )
    assert bad.get("error") == "States.Runtime", (
        f"the execution must fail with States.Runtime, got {bad.get('error')!r}"
    )
    cause = bad.get("cause") or ""
    assert "'Pick'" in cause and "$.order" in cause, (
        f"the cause must name the state 'Pick' and the path $.order, got {cause!r}"
    )
    bad_path = _entered(sfn, bad["executionArn"])
    assert "Pick" in bad_path, f"the branch must have entered 'Pick', entered {bad_path!r}"
    assert not (_HANDLERS | {"Finished"}) & set(bad_path), (
        f"no catcher and no Next may run after States.Runtime, entered {bad_path!r}"
    )

    _delete_machine(sfn, machine, _budget_s(ctx, 240.0), settle_on_deleting=False)
    got = _refusal(lambda: sfn.start_execution(stateMachineArn=machine, input="{}"))
    assert got == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{machine}'"), (
        f"starting the deleted machine must be refused as not found, got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
