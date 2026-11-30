"""jsonata-task-query-evaluation-error-caught-by-the-catcher-naming-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-task-query-evaluation-error-caught-by-the-catcher-naming-it"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")

_DEFINITION = {
    "Comment": "A JSONata Task whose timeout is computed from the execution input",
    "QueryLanguage": "JSONata",
    "StartAt": "WhoAmI",
    "States": {
        "WhoAmI": {
            "Type": "Task",
            "Resource": "arn:aws:states:::aws-sdk:sts:getCallerIdentity",
            "Arguments": {},
            "TimeoutSeconds": "{% $number($states.input.timeout) %}",
            "Output": {
                "timeout": "{% $number($states.input.timeout) %}",
                "called": "{% $exists($states.result.UserId) %}",
            },
            "Catch": [
                {"ErrorEquals": ["States.Timeout"], "Next": "TimedOut"},
                {"ErrorEquals": ["States.QueryEvaluationError"],
                 "Output": {"handled": "{% $states.errorOutput %}",
                            "input": "{% $states.input %}"},
                 "Next": "EvaluationHandled"},
                {"ErrorEquals": ["States.ALL"], "Output": "{% $states.errorOutput %}",
                 "Next": "Fallback"},
            ],
            "Next": "Done",
        },
        "TimedOut": {"Type": "Pass", "End": True},
        "EvaluationHandled": {"Type": "Pass", "End": True},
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
    """An execution role with no policies: STS GetCallerIdentity needs no permission."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-qe-role-")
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
    name = ctx.unique_name("sim2real-sfn-qe-")
    delay = 2.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": "query-evaluation"}],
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


def _execute_once_role_assumable(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Run the control, rerunning while a just-created role cannot yet be assumed."""
    delay = 2.0
    for attempt in range(8):
        desc = _execute(ctx, sfn, machine_arn, payload)
        out = json.loads(desc.get("output") or "{}")
        propagating = (
            isinstance(out, dict) and out.get("Error") == "States.TaskFailed"
            and "not authorized to assume the provided role" in str(out.get("Cause"))
        )
        if not propagating or attempt == 7:
            return desc
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    raise AssertionError("unreachable: the loop returns on its last attempt")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A JSONata Task whose TimeoutSeconds expression cannot evaluate raises
    States.QueryEvaluationError before the task is scheduled; the catcher naming that error,
    not an earlier States.Timeout or a later States.ALL one, receives its Error and Cause.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _make_machine(ctx, sfn, _make_role(ctx))

    ok = _execute_once_role_assumable(ctx, sfn, machine, {"timeout": "30"})
    assert ok["status"] == "SUCCEEDED", (
        f"a numeric timeout must let the task run, got {ok['status']!r} "
        f"error={ok.get('error')!r} cause={ok.get('cause')!r}"
    )
    assert json.loads(ok["output"]) == {"timeout": 30, "called": True}, (
        f"the task output must carry the evaluated timeout and the call's result, "
        f"got {ok.get('output')!r}"
    )
    ok_events = _events(sfn, ok["executionArn"])
    ok_types = {e["type"] for e in ok_events}
    assert {"TaskScheduled", "TaskSucceeded"} <= ok_types, (
        f"the control must schedule and complete the task, saw {sorted(ok_types)!r}"
    )
    assert _entered(ok_events) == ["WhoAmI", "Done"], (
        f"the control must go WhoAmI -> Done, entered {_entered(ok_events)!r}"
    )

    bad_input = {"timeout": "thirty"}
    bad = _execute(ctx, sfn, machine, bad_input)
    assert bad["status"] == "SUCCEEDED", (
        f"the catcher must turn the evaluation failure into a caught path, got "
        f"{bad['status']!r} error={bad.get('error')!r} cause={bad.get('cause')!r}"
    )
    out = json.loads(bad["output"])
    handled = out.get("handled")
    assert isinstance(handled, dict) and set(handled) == {"Error", "Cause"}, (
        f"the catcher's errorOutput must be exactly Error and Cause, got {handled!r}"
    )
    assert handled["Error"] == "States.QueryEvaluationError", (
        f"the caught error must be States.QueryEvaluationError, got {handled['Error']!r}"
    )
    assert isinstance(handled["Cause"], str) and "'WhoAmI'" in handled["Cause"], (
        f"the caught cause must name the state 'WhoAmI', got {handled['Cause']!r}"
    )
    assert out.get("input") == bad_input, (
        f"$states.input in the catcher must be the state's input, got {out.get('input')!r}"
    )
    bad_events = _events(sfn, bad["executionArn"])
    path = _entered(bad_events)
    assert path == ["WhoAmI", "EvaluationHandled"], (
        f"only the catcher naming the error may run, entered {path!r}"
    )
    lifecycle = {"TaskScheduled", "TaskStarted", "TaskSucceeded", "TaskFailed"}
    scheduled = [e["type"] for e in bad_events if e["type"] in lifecycle]
    assert scheduled == [], (
        f"no task may be scheduled when its fields fail to evaluate, saw {scheduled!r}"
    )

    _delete_machine(sfn, machine, _budget_s(ctx, 240.0), settle_on_deleting=False)
    got = _refusal(lambda: sfn.describe_state_machine(stateMachineArn=machine))
    assert got == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{machine}'"), (
        f"reading the deleted machine must be refused as not found, got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
