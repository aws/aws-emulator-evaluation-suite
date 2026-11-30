"""jsonata-string-with-a-string-prettify-fails-signature-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-string-with-a-string-prettify-fails-signature-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Pick",
    "States": {
        "Pick": {
            "Type": "Choice",
            "Choices": [{"Condition": "{% $states.input.mode = 'word' %}", "Next": "WordFlag"}],
            "Default": "BooleanFlag",
        },
        "BooleanFlag": {
            "Type": "Pass",
            "Output": {
                "pretty": "{% $string($states.input.doc, true) %}",
                "compact": "{% $string($states.input.doc) %}",
            },
            "End": True,
        },
        "WordFlag": {
            "Type": "Pass",
            "Output": {"pretty": "{% $string($states.input.doc, 'yes') %}"},
            "End": True,
        },
    },
}

_DOC = {"sku": "A-17", "qty": 3, "tags": ["x", "y"]}
_EVAL_ERROR = "States.QueryEvaluationError"


def _undo_unless_gone(undo, *gone_codes):
    """Cleanup that calls ``undo``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-str2-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_STATES),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _state_machine(ctx, role_arn: str) -> str:
    """Create the machine; a new role can take seconds before Step Functions may assume it."""
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-sfn-str2-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(_DEFINITION),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _undo_unless_gone(
            lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist"
        )
    )
    return arn


def _run_to_end(ctx, sm_arn: str, payload: dict) -> dict:
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("run-"), input=json.dumps(payload)
    )["executionArn"]
    left = ctx.time_left() or 120.0
    deadline = time.monotonic() + max(15.0, min(90.0, left - 30.0))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)


def _history(ctx, exec_arn: str) -> list:
    pages = ctx.client("stepfunctions").get_paginator("get_execution_history").paginate(
        executionArn=exec_arn
    )
    return [event for page in pages for event in page["events"]]


def _failure_details(events: list) -> dict:
    failed = [e for e in events if e["type"] == "ExecutionFailed"]
    assert len(failed) == 1, f"expected one ExecutionFailed event, got {len(failed)}"
    return failed[0]["executionFailedEventDetails"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A JSONata $string whose prettify argument is a string fails the execution with the T0410
    signature error naming argument 2; a boolean true pretty-prints with a two-space indent.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sm_arn = _state_machine(ctx, _execution_role(ctx))

    good = _run_to_end(ctx, sm_arn, {"mode": "flag", "doc": _DOC})
    assert good["status"] == "SUCCEEDED", (
        f"boolean prettify: status {good['status']!r}, cause {good.get('cause')!r}"
    )
    out = json.loads(good["output"])
    assert out.get("pretty") == json.dumps(_DOC, indent=2), f"pretty form {out.get('pretty')!r}"
    assert out.get("compact") == json.dumps(_DOC, separators=(",", ":")), (
        f"compact form {out.get('compact')!r}"
    )

    bad = _run_to_end(ctx, sm_arn, {"mode": "word", "doc": _DOC})
    assert bad["status"] == "FAILED", f"string prettify: status {bad['status']!r}"
    cause = (
        "An error occurred while executing the state 'WordFlag' (entered at the event id #4). "
        "The JSONata expression '$string($states.input.doc, 'yes')' specified for the field "
        "'Output/pretty' threw an error during evaluation. T0410: Argument 2 of function "
        '"string" does not match function signature'
    )
    assert (bad.get("error"), bad.get("cause")) == (_EVAL_ERROR, cause), (
        f"error {bad.get('error')!r}, cause {bad.get('cause')!r}"
    )
    assert bad.get("output") is None, f"a failed execution produced output {bad.get('output')!r}"

    events = _history(ctx, bad["executionArn"])
    details = _failure_details(events)
    assert (details.get("error"), details.get("cause")) == (_EVAL_ERROR, cause), (
        f"history failure {details!r}"
    )
    exits = [e["stateExitedEventDetails"]["name"] for e in events if "stateExitedEventDetails" in e]
    assert exits == ["Pick"], f"states exited {exits!r}; WordFlag must not exit"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
