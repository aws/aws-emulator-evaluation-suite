"""jsonata-hash-numeric-source-fails-execution-rejected."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-hash-numeric-source-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_DELETE_WAIT_S = 420.0

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_EXPR = "$hash($states.input.data, 'SHA-256')"
_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Digest",
    "States": {
        "Digest": {"Type": "Pass", "Output": {"digest": "{% " + _EXPR + " %}"}, "End": True},
    },
}


def _gone_ok(undo, *missing):
    """Run ``undo``; only the named not-found codes count as already gone, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _drop_machine(sfn, arn: str, deadline_s: float = _DELETE_WAIT_S) -> None:
    """Delete the machine and wait until it is gone, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    # A STANDARD machine stays DELETING for minutes; back off so the wait costs few reads.
    deadline = time.monotonic() + deadline_s
    pause = 2.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} {deadline_s} s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _standard_machine(ctx, sfn, definition: dict) -> str:
    """A STANDARD machine on a fresh role, retried while the role propagates."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-hshx-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-hshx-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable by states.amazonaws.com for a few seconds.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a))
    return arn


def _finish(sfn, machine: str, payload: dict) -> dict:
    """Start an execution with ``payload`` and poll DescribeExecution to a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + 90
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after 90 s for input {payload!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$hash given a number as its source fails the execution with States.QueryEvaluationError,
    while the same digits as a string hash to their SHA-256 hex digest.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _standard_machine(ctx, sfn, _DEFINITION)

    good = _finish(sfn, machine, {"data": "42"})
    assert good["status"] == "SUCCEEDED", (
        f"$hash('42', 'SHA-256') must evaluate; status={good['status']!r} "
        f"error={good.get('error')!r} cause={good.get('cause')!r}"
    )
    want_digest = hashlib.sha256(b"42").hexdigest()
    assert json.loads(good["output"]) == {"digest": want_digest}, (
        f"$hash('42', 'SHA-256') output was {good.get('output')!r}, expected {want_digest!r}"
    )

    bad = _finish(sfn, machine, {"data": 42})
    assert bad["status"] == "FAILED", (
        f"a numeric source must fail the execution, got {bad['status']!r} "
        f"output={bad.get('output')!r}"
    )
    got = (bad.get("error"), bad.get("cause"))
    want = (
        "States.QueryEvaluationError",
        "An error occurred while executing the state 'Digest' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output/digest' threw an "
        'error during evaluation. T0410: Argument 1 of function "hash" does not match '
        "function signature",
    )
    assert got == want, f"failure was {got!r}, expected {want!r}"
    assert "output" not in bad, f"a failed execution carried output {bad.get('output')!r}"

    events = sfn.get_execution_history(executionArn=bad["executionArn"], maxResults=100)["events"]
    kinds = [e["type"] for e in events]
    assert "PassStateExited" not in kinds, f"the failing Pass state still exited: {kinds!r}"
    failed = [e["executionFailedEventDetails"] for e in events if e["type"] == "ExecutionFailed"]
    assert [f.get("error") for f in failed] == ["States.QueryEvaluationError"], (
        f"history ExecutionFailed details were {failed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
