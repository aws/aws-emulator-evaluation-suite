"""jsonata-distinct-with-a-second-argument-is-caught-as-a-signature-error-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-distinct-with-a-second-argument-is-caught-as-a-signature-error-rejected"
GROUP = "jsonata-functions"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_ONE_ARG = "$distinct($states.input.items)"
_TWO_ARGS = "$distinct($states.input.items, $states.input.flag)"

# The input's arity field picks the branch; a catcher on the Parallel state turns the evaluation
# failure into output, so the refusal is read from what the catcher received.
_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Guarded",
    "States": {
        "Guarded": {
            "Type": "Parallel",
            "Branches": [{
                "StartAt": "Arity",
                "States": {
                    "Arity": {
                        "Type": "Choice",
                        "Choices": [
                            {"Condition": "{% $states.input.arity = 2 %}", "Next": "Two"},
                        ],
                        "Default": "One",
                    },
                    "One": {"Type": "Pass", "Output": {"unique": "{% " + _ONE_ARG + " %}"},
                            "End": True},
                    "Two": {"Type": "Pass", "Output": {"unique": "{% " + _TWO_ARGS + " %}"},
                            "End": True},
                },
            }],
            "Output": {"result": "{% $states.result[0].unique %}"},
            "Catch": [{
                "ErrorEquals": ["States.QueryEvaluationError"],
                "Output": {"caught": "{% $states.errorOutput %}"},
                "Next": "Recovered",
            }],
            "End": True,
        },
        "Recovered": {"Type": "Pass", "End": True},
    },
}

_ITEMS = ["k", "q", "k", "z", "q"]


def _swallow_missing(undo, *missing_codes):
    """A cleanup that runs ``undo``; it returns quietly only on the resource's not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return go


def _remove_machine(sfn, arn: str) -> None:
    """Delete the machine; done once it is gone, or DELETING with no execution still running."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(8):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not running:
            return
        time.sleep(2)
    raise AssertionError("state machine neither gone nor idle in DELETING 16 s after its delete")


def _make_machine(ctx, sfn, role_arn: str) -> str:
    """Create the JSONata machine; the fresh role may not be assumable for a few seconds."""
    name = ctx.unique_name("sim2real-sfn-dist2-")
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, roleArn=role_arn, type="STANDARD",
                definition=json.dumps(_DEFINITION),
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _finish(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution and read DescribeExecution until it leaves RUNNING."""
    run_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("run-"), input=json.dumps(payload)
    )["executionArn"]
    limit = time.monotonic() + max(20.0, min(120.0, (ctx.time_left() or 150.0) - 40.0))
    while True:
        seen = sfn.describe_execution(executionArn=run_arn)
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > limit:
            raise AssertionError(f"execution never left RUNNING; last status {seen['status']!r}")
        time.sleep(1)


def _entered(sfn, run_arn: str) -> list:
    """Names of the states the execution entered, in history order."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return [
        e["stateEnteredEventDetails"]["name"]
        for page in pages for e in page["events"] if "stateEnteredEventDetails" in e
    ]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$distinct given a second argument raises States.QueryEvaluationError with a T0410 signature
    error that a Catch receives, while the one-argument call on the same items drops repeats.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-dist2-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine_arn = _make_machine(ctx, sfn, role_arn)
    ctx.on_cleanup(_swallow_missing(
        lambda: _remove_machine(sfn, machine_arn), "StateMachineDoesNotExist"))

    control = _finish(ctx, sfn, machine_arn, {"arity": 1, "items": _ITEMS, "flag": True})
    assert control["status"] == "SUCCEEDED", (
        f"one-argument run: status {control['status']!r}, cause {control.get('cause')!r}"
    )
    assert json.loads(control["output"]) == {"result": ["k", "q", "z"]}, (
        f"one-argument $distinct output {control['output']!r}"
    )
    assert "Recovered" not in _entered(sfn, control["executionArn"]), "the control was caught"

    refused = _finish(ctx, sfn, machine_arn, {"arity": 2, "items": _ITEMS, "flag": True})
    assert refused["status"] == "SUCCEEDED", (
        f"caught run: status {refused['status']!r}, cause {refused.get('cause')!r}"
    )
    caught = json.loads(refused["output"]).get("caught")
    assert isinstance(caught, dict) and set(caught) == {"Error", "Cause"}, (
        f"the catcher received {caught!r}"
    )
    assert caught["Error"] == "States.QueryEvaluationError", f"error {caught['Error']!r}"
    want_cause = re.compile(
        r"An error occurred while executing the state 'Two' \(entered at the event id #\d+\)\. "
        r"The JSONata expression '" + re.escape(_TWO_ARGS) + r"' specified for the field "
        r"'Output/unique' threw an error during evaluation\. T0410: Argument 2 of function "
        r'"distinct" does not match function signature'
    )
    assert want_cause.fullmatch(caught["Cause"]), f"cause {caught['Cause']!r}"
    assert "result" not in json.loads(refused["output"]), f"output {refused['output']!r}"
    path = _entered(sfn, refused["executionArn"])
    assert path == ["Guarded", "Arity", "Two", "Recovered"], f"states entered {path!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
