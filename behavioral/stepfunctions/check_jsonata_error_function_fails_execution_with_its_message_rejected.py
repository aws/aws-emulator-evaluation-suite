"""jsonata-error-function-fails-execution-with-its-message-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-error-function-fails-execution-with-its-message-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_STATES_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_ENDED = frozenset({"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"})
# The JSONata part of a QueryEvaluationError cause: state, field, then the JSONata code and text.
_CAUSE = re.compile(
    r"^An error occurred while executing the state '(?P<state>[^']+)' "
    r"\(entered at the event id #\d+\)\. The JSONata expression '.+' specified for the field "
    r"'(?P<field>[^']+)' threw an error during evaluation\. (?P<code>[A-Z]\d{4}): (?P<text>.*)$",
    re.S,
)
_REASON = "ledger totals disagree"
_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Inspect",
    "States": {
        "Inspect": {
            "Type": "Choice",
            "Choices": [
                {"Condition": "{% $states.input.mode = 'reasoned' %}", "Next": "RaiseReasoned"},
                {"Condition": "{% $states.input.mode = 'bare' %}", "Next": "RaiseBare"},
            ],
            "Default": "Balance",
        },
        "RaiseReasoned": {
            "Type": "Pass", "Output": {"verdict": "{% $error('" + _REASON + "') %}"}, "End": True,
        },
        "RaiseBare": {"Type": "Pass", "Output": {"verdict": "{% $error() %}"}, "End": True},
        "Balance": {
            "Type": "Pass",
            "Output": {"verdict": "{% 'balanced at ' & $string($states.input.total) %}"},
            "End": True,
        },
    },
}


def _budget(ctx, ceiling: float, reserve: float = 20.0) -> float:
    """``ceiling`` seconds, or less when the runner has less left (never under 10 s)."""
    left = ctx.time_left()
    return ceiling if left is None else max(10.0, min(ceiling, left - reserve))


def _drop_role(iam, name: str):
    def undo() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
    return undo


def _retire(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine, then read it until Step Functions reports it does not exist.

    A STANDARD machine can stay readable for minutes after its delete; its role must outlive it.
    """
    sfn.delete_state_machine(stateMachineArn=arn)
    stop = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"machine still readable {budget_s:.0f}s after DeleteStateMachine")
        time.sleep(2)


def _build(ctx, iam, sfn) -> str:
    role = ctx.unique_name("sim2real-jerr-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_STATES_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop_role(iam, role))
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-jerr-"), definition=json.dumps(_DEFINITION),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions may not yet be able to assume a role IAM has only just created.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=arn: _retire(sfn, a, _budget(ctx, 360.0, 5.0)))
    return arn


def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    run_arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    stop = time.monotonic() + _budget(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] in _ENDED:
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"execution of {payload!r} still {desc['status']!r}")
        time.sleep(1)


def _events(sfn, run_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return [event for page in pages for event in page["events"]]


def _raised(sfn, desc: dict, state: str) -> tuple:
    """Grade a failed run: no output, one EvaluationFailed in ``state``; return its JSONata error."""
    assert desc["status"] == "FAILED", (
        f"the run routed to {state} ended {desc['status']!r} with output {desc.get('output')!r}"
    )
    assert desc.get("error") == "States.QueryEvaluationError", (
        f"the run routed to {state} failed with {desc.get('error')!r}"
    )
    assert "output" not in desc, f"the failed run still produced output {desc.get('output')!r}"
    history = _events(sfn, desc["executionArn"])
    kinds = [e["type"] for e in history]
    failed = [e["evaluationFailedEventDetails"] for e in history if e["type"] == "EvaluationFailed"]
    assert len(failed) == 1, f"expected one EvaluationFailed event, history was {kinds!r}"
    assert (failed[0].get("state"), failed[0].get("location")) == (state, "Output/verdict"), (
        f"EvaluationFailed names state/location {failed[0].get('state')!r}/"
        f"{failed[0].get('location')!r}"
    )
    assert "PassStateExited" not in kinds, f"the raising Pass state still exited: {kinds!r}"
    assert kinds[-1] == "ExecutionFailed", f"history ends with {kinds[-1]!r}"
    found = _CAUSE.match(desc.get("cause") or "")
    assert found, f"cause does not have the JSONata evaluation shape: {desc.get('cause')!r}"
    assert (found["state"], found["field"]) == (state, "Output/verdict"), (
        f"cause names state/field {found['state']!r}/{found['field']!r}"
    )
    return found["code"], found["text"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $error in a JSONata Pass state fails the execution with States.QueryEvaluationError,
    JSONata code D3137 and the given message (a fixed text with no argument); a sibling path succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    machine = _build(ctx, iam, sfn)

    calm = _execute(ctx, sfn, machine, {"mode": "none", "total": 42})
    assert calm["status"] == "SUCCEEDED", (
        f"the path without $error ended {calm['status']!r}: {calm.get('cause')!r}"
    )
    assert json.loads(calm["output"]) == {"verdict": "balanced at 42"}, (
        f"the path without $error gave {calm['output']!r}"
    )

    reasoned = _execute(ctx, sfn, machine, {"mode": "reasoned", "total": 42})
    got = _raised(sfn, reasoned, "RaiseReasoned")
    assert got == ("D3137", _REASON), f"$error('{_REASON}') raised {got!r}"

    bare = _execute(ctx, sfn, machine, {"mode": "bare", "total": 42})
    got = _raised(sfn, bare, "RaiseBare")
    assert got == ("D3137", "$error() function evaluated"), f"$error() raised {got!r}"

    _retire(sfn, machine, _budget(ctx, 360.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
