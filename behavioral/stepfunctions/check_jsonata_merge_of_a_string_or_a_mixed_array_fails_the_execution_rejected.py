"""jsonata-merge-of-a-string-or-a-mixed-array-fails-the-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-merge-of-a-string-or-a-mixed-array-fails-the-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Combine",
    "States": {
        "Combine": {"Type": "Pass", "Output": "{% $merge($states.input.parts) %}", "End": True},
    },
}

# A lone string is wrapped as a one-element array, so it fails the same element-type test.
_CAUSE = (
    "An error occurred while executing the state 'Combine' (entered at the event id #2). "
    "The JSONata expression '$merge($states.input.parts)' specified for the field 'Output' "
    'threw an error during evaluation. T0412: Argument 1 of function "merge" must be an array '
    'of "objects"'
)


def _undo(fn, *gone_codes):
    """A cleanup callable: the named not-found codes mean already gone, anything else raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _seconds(ctx, fallback: float) -> float:
    """How long a wait may run: what the runner leaves, at least 15 s."""
    left = ctx.time_left()
    return fallback if left is None else max(15.0, left - 10.0)


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine; done once it is gone, or DELETING with nothing left running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + _seconds(ctx, 90.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine {status} with {len(running)} running execution(s)")
        time.sleep(2)


def _machine(ctx, sfn, iam) -> str:
    """A STANDARD machine run by a fresh role that has no permissions of its own."""
    role = ctx.unique_name("sim2real-sfnmerge-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfnmerge-"), definition=json.dumps(_DEFINITION),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            # poll-interval: a new role becomes assumable with no readable signal
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(ctx, sfn, a))
        return arn
    raise AssertionError("unreachable")


def _execute(ctx, sfn, arn: str, payload: dict) -> dict:
    """Start one execution and read it until it leaves RUNNING."""
    run_arn = sfn.start_execution(stateMachineArn=arn, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + _seconds(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution for {payload!r} still RUNNING at its deadline")
        time.sleep(1)


def _event_types(sfn, run_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return [e["type"] for page in pages for e in page["events"]]


def _refused(ctx, sfn, arn: str, parts, cause: str) -> None:
    """``parts`` fails the execution in the Combine state with the exact cause, and no output."""
    desc = _execute(ctx, sfn, arn, {"parts": parts})
    got = (desc["status"], desc.get("error"), desc.get("cause"))
    assert got == ("FAILED", "States.QueryEvaluationError", cause), (
        f"$merge of {parts!r} ended {got!r}"
    )
    assert "output" not in desc, f"a failed $merge left output {desc['output']!r}"
    events = _event_types(sfn, desc["executionArn"])
    assert "PassStateEntered" in events and "PassStateExited" not in events, (
        f"$merge of {parts!r} must fail inside Combine; history types {events!r}"
    )


def _merged(ctx, sfn, arn: str, parts, want: dict) -> None:
    desc = _execute(ctx, sfn, arn, {"parts": parts})
    assert desc["status"] == "SUCCEEDED", (
        f"$merge of {parts!r} ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])
    assert got == want, f"$merge of {parts!r} gave {got!r}, expected {want!r}"


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$merge fails the execution with States.QueryEvaluationError for a string argument and for
    an array holding a non-object, while the object and the all-object array beside them merge.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    arn = _machine(ctx, sfn, iam)

    _merged(ctx, sfn, arn, [{"a": 1}, {"b": 2}], {"a": 1, "b": 2})
    _refused(ctx, sfn, arn, [{"a": 1}, 2], _CAUSE)
    _merged(ctx, sfn, arn, {"a": 1}, {"a": 1})
    _refused(ctx, sfn, arn, "a=1", _CAUSE)
    # The machine still merges once valid parts come back.
    _merged(ctx, sfn, arn, [{"a": 1}, {"a": 2, "c": None}], {"a": 2, "c": None})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
