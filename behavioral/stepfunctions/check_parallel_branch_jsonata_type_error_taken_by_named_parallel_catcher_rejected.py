"""parallel-branch-jsonata-type-error-taken-by-named-parallel-catcher-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-branch-jsonata-type-error-taken-by-named-parallel-catcher-rejected"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_ERROR = "States.QueryEvaluationError"
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
# A short bound: an idle DELETING machine no longer uses its role.
_GONE_WAIT_S = 40.0

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Fan",
    "States": {
        "Fan": {
            "Type": "Parallel",
            "Branches": [
                {"StartAt": "Add", "States": {"Add": {
                    "Type": "Pass",
                    "Output": "{% $states.input.left + $states.input.right %}",
                    "End": True,
                }}},
                {"StartAt": "Tag", "States": {"Tag": {
                    "Type": "Pass", "Output": "{% 'second-branch' %}", "End": True,
                }}},
            ],
            "Catch": [
                {"ErrorEquals": ["States.Timeout", "States.NoChoiceMatched"], "Next": "Misrouted"},
                {"ErrorEquals": [_ERROR], "Output": "{% $states.errorOutput %}",
                 "Next": "Recovered"},
            ],
            "Next": "Summed",
        },
        "Misrouted": {"Type": "Fail", "Error": "Route.Wrong", "Cause": "first catcher took it"},
        "Recovered": {"Type": "Succeed"},
        "Summed": {
            "Type": "Pass",
            "Output": "{% {'total': $states.input[0], 'other': $states.input[1]} %}",
            "End": True,
        },
    },
}


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _wait_s(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 30.0))


def _execution_role(ctx) -> str:
    """A role states.amazonaws.com may assume; Pass, Succeed and Fail states call nothing."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-qee-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/sim2real-sfn-qee-[\w+=,.@-]+",
                        role["Arn"]), f"CreateRole returned an ARN of unexpected shape: {role['Arn']!r}"
    return role["Arn"]


def _remove_machine(sfn, arn: str) -> None:
    """Delete the machine; done once reads miss it, or it is DELETING with nothing running
    that could still assume its role."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _GONE_WAIT_S
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        live = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not live:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"state machine {status!r} with {len(live)} running execution(s) "
                f"{_GONE_WAIT_S} s after DeleteStateMachine"
            )
        time.sleep(2)


def _create_machine(ctx, sfn, role_arn: str) -> str:
    """CreateStateMachine, retried with backoff only while the fresh role is not assumable yet."""
    name = ctx.unique_name("sim2real-sfn-qee-")
    delay = 1.0
    for attempt in range(1, 11):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(_DEFINITION),
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 10:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: _remove_machine(sfn, arn), "StateMachineDoesNotExist"))
    assert re.fullmatch(r"arn:aws[a-z-]*:states:[a-z0-9-]+:\d{12}:stateMachine:sim2real-sfn-qee-[\w-]+",
                        arn), f"CreateStateMachine returned an ARN of unexpected shape: {arn!r}"
    return arn


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    """Start one execution and poll DescribeExecution to a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(sfn, arn), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at the end of its wait")
        time.sleep(1)


def _events(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event for page in pages for event in page["events"]]


def _entered(events: list) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in events if "stateEnteredEventDetails" in e]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Adding a string to a number in a Parallel branch's JSONata Output raises
    States.QueryEvaluationError, which skips a catcher naming other errors and is taken by the
    next catcher naming it; two numbers sum and the Parallel continues normally.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _create_machine(ctx, sfn, _execution_role(ctx))

    # Legal neighbour: both operands are numbers, so the branch evaluates and nothing is caught.
    good = _execute(ctx, sfn, machine, {"left": 17, "right": 25})
    assert good["status"] == "SUCCEEDED", (
        f"two numeric operands must succeed, got {good['status']!r} "
        f"error={good.get('error')!r} cause={good.get('cause')!r}"
    )
    assert json.loads(good["output"]) == {"total": 42, "other": "second-branch"}, (
        f"the Parallel must hand on both branch results in order, got {good.get('output')!r}"
    )
    good_path = _entered(_events(sfn, good["executionArn"]))
    assert "Summed" in good_path and "Recovered" not in good_path, (
        f"the numeric run must leave the Parallel through Next, entered {good_path!r}"
    )

    bad = _execute(ctx, sfn, machine, {"left": 17, "right": "twenty-five"})
    assert bad["status"] == "SUCCEEDED", (
        f"the named catcher must recover the execution, got {bad['status']!r} "
        f"error={bad.get('error')!r} cause={bad.get('cause')!r}"
    )
    caught = json.loads(bad["output"])
    assert sorted(caught) == ["Cause", "Error"] and caught["Error"] == _ERROR, (
        f"the catcher's error output must be Error {_ERROR!r} with a Cause, got {caught!r}"
    )
    assert isinstance(caught["Cause"], str) and caught["Cause"].strip(), (
        f"the error output's Cause must be a non-empty string, got {caught['Cause']!r}"
    )

    events = _events(sfn, bad["executionArn"])
    path = _entered(events)
    assert "Recovered" in path, f"the catcher naming {_ERROR} was never taken; entered {path!r}"
    assert "Misrouted" not in path and "Summed" not in path, (
        f"only the second catcher may route the error, and Next must not run; entered {path!r}"
    )
    failed_evals = [e["evaluationFailedEventDetails"] for e in events
                    if "evaluationFailedEventDetails" in e]
    assert [(d["state"], d["error"]) for d in failed_evals] == [("Add", _ERROR)], (
        f"exactly one EvaluationFailed event, for state 'Add' with {_ERROR}, was expected; "
        f"got {failed_evals!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
