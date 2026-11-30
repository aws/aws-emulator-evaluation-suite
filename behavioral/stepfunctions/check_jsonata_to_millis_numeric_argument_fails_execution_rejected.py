"""jsonata-to-millis-numeric-argument-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-to-millis-numeric-argument-fails-execution-rejected"
GROUP = "jsonata-functions"
SERVICES = ["stepfunctions"]

_STATE = "ConvertStamp"
_TRUST = {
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
    "StartAt": _STATE,
    "States": {
        _STATE: {
            "Type": "Pass",
            "Output": {"epochMs": "{% $toMillis($states.input.stamp) %}"},
            "End": True,
        }
    },
}
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _ignore_missing(undo, *gone: str):
    """Wrap a delete so only the resource's own not-found codes are tolerated."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _do


def _drop_machine(sfn, arn: str, ctx) -> None:
    """Delete the machine once no execution runs, then wait until it is gone or DELETING."""
    # The execution list can trail DescribeExecution, so wait for it to show none running.
    settle = time.monotonic() + 20
    while True:
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if not running:
            break
        if time.monotonic() > settle:
            raise AssertionError(f"{len(running)} execution(s) still listed RUNNING at teardown")
        time.sleep(2)
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + max(10.0, min(30.0, _time_left(ctx) - 10))
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # With no execution left, a DELETING machine no longer assumes its role.
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} after its delete")
        time.sleep(2)


def _make_machine(ctx, sfn, name: str, role_arn: str) -> str:
    """Create the machine, retrying while the new role is not yet assumable by the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_DEFINITION),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _finish(ctx, sfn, machine: str, payload: dict) -> dict:
    """Start one execution with ``payload`` and return its terminal DescribeExecution."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + max(15.0, _time_left(ctx) - 30)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} when the wait ran out")
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """JSONata $toMillis turns an ISO 8601 string into epoch milliseconds, but a number in its
    string argument fails the execution with States.QueryEvaluationError and yields no output.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-tomillis-")
    machine_name = ctx.unique_name("sim2real-tomillis-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine = _make_machine(ctx, sfn, machine_name, role_arn)
    ctx.on_cleanup(lambda m=machine: _drop_machine(sfn, m, ctx))

    stamp = "2024-03-01T12:30:15.250Z"
    expected_ms = 1709296215250
    good = _finish(ctx, sfn, machine, {"stamp": stamp})
    assert good["status"] == "SUCCEEDED", (
        f"$toMillis({stamp!r}) ended {good['status']!r}, error={good.get('error')!r} "
        f"cause={good.get('cause')!r}"
    )
    out = json.loads(good["output"])
    assert out == {"epochMs": expected_ms}, f"$toMillis({stamp!r}) output {out!r}"

    bad = _finish(ctx, sfn, machine, {"stamp": expected_ms})
    assert bad["status"] == "FAILED", (
        f"$toMillis of a number ended {bad['status']!r} with output {bad.get('output')!r}"
    )
    assert bad.get("error") == "States.QueryEvaluationError", (
        f"$toMillis of a number failed with {bad.get('error')!r}, cause={bad.get('cause')!r}"
    )
    assert "output" not in bad, f"a failed execution reported output {bad.get('output')!r}"

    events = sfn.get_execution_history(executionArn=bad["executionArn"], maxResults=100)["events"]
    kinds = [e["type"] for e in events]
    failed = [e["evaluationFailedEventDetails"] for e in events if e["type"] == "EvaluationFailed"]
    assert len(failed) == 1, f"expected one EvaluationFailed event, history types {kinds!r}"
    detail = failed[0]
    assert (detail.get("state"), detail.get("location"), detail.get("error")) == (
        _STATE,
        "Output/epochMs",
        "States.QueryEvaluationError",
    ), f"EvaluationFailed details {detail!r}"
    assert "PassStateExited" not in kinds, f"the failing Pass state still exited: {kinds!r}"
    assert kinds[-1] == "ExecutionFailed", f"history ends with {kinds[-1]!r}, types {kinds!r}"
    assert detail.get("cause") == bad.get("cause"), (
        f"the event cause {detail.get('cause')!r} differs from the execution's {bad.get('cause')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
