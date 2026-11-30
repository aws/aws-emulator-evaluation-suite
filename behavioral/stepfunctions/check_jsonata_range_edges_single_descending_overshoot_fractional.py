"""jsonata-range-edges-single-descending-overshoot-fractional."""
from __future__ import annotations

import math
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-range-edges-single-descending-overshoot-fractional"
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

_CASES = {
    "single": [5, 5, 1],
    "zero": [0, 0, 1],
    "descending": [3, 0, -1],
    "overshoot": [0, 5, 2],
    "fractional": [0.9, 2.5, 1],
}
_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Spread",
    "States": {
        "Spread": {
            "Type": "Pass",
            "Output": {
                key: "{% $range($states.input." + key + "[0], $states.input." + key
                     + "[1], $states.input." + key + "[2]) %}"
                for key in _CASES
            },
            "End": True,
        },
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
    role = ctx.unique_name("sim2real-sfn-rng-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-rng-")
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


def _documented_range(first, last, step):
    """Integer arguments rounded down, from ``first`` by ``step`` until ``last`` is passed.

    A one-element result is a JSONata singleton sequence, which evaluates to the bare value.
    """
    first, last, step = (math.floor(v) for v in (first, last, step))
    values, value = [], first
    while (value <= last) if step > 0 else (value >= last):
        values.append(value)
        value += step
    return values[0] if len(values) == 1 else values


def _exited_output(sfn, execution_arn: str) -> dict:
    """The output the Pass state recorded in the execution history as it exited."""
    events = sfn.get_execution_history(executionArn=execution_arn, maxResults=100)["events"]
    exits = [e["stateExitedEventDetails"] for e in events if e["type"] == "PassStateExited"]
    assert len(exits) == 1, f"expected one PassStateExited event, history had {len(exits)}"
    return json.loads(exits[0]["output"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$range at its edges: equal bounds give the bare value, a negative step counts down, a step
    that overshoots stops before the end, and fractional arguments are rounded down.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _standard_machine(ctx, sfn, _DEFINITION)

    done = _finish(sfn, machine, _CASES)
    assert done["status"] == "SUCCEEDED", (
        f"every $range call must evaluate; status={done['status']!r} error={done.get('error')!r} "
        f"cause={done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    want = {key: _documented_range(*args) for key, args in _CASES.items()}
    assert out == want, f"$range results were {out!r}, expected {want!r} for arguments {_CASES!r}"

    recorded = _exited_output(sfn, done["executionArn"])
    assert recorded == out, f"history output {recorded!r} differs from execution output {out!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
