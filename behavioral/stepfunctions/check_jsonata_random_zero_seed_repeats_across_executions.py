"""jsonata-random-zero-seed-repeats-across-executions."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-random-zero-seed-repeats-across-executions"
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

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Draw",
    "States": {
        "Draw": {
            "Type": "Pass",
            "Output": {"given": "{% $random($states.input.seed) %}", "literal": "{% $random(0) %}"},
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
    role = ctx.unique_name("sim2real-sfn-rnd-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-rnd-")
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


def _draw(sfn, machine: str, seed) -> dict:
    """The two numbers one execution drew with ``seed`` and with the literal seed 0."""
    done = _finish(sfn, machine, {"seed": seed})
    assert done["status"] == "SUCCEEDED", (
        f"$random({seed!r}) must evaluate; status={done['status']!r} error={done.get('error')!r} "
        f"cause={done.get('cause')!r}"
    )
    return json.loads(done["output"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$random with seed 0 returns one number in [0, 1) in every execution, and a fractional
    seed below 1 rounds down to the same seed and the same number, while seed 5 draws another.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _standard_machine(ctx, sfn, _DEFINITION)

    first = _draw(sfn, machine, 0)
    value = first.get("given")
    assert isinstance(value, float) and 0 <= value < 1, f"$random(0) gave {value!r}"
    assert first.get("literal") == value, (
        f"$random(0) from input and as a literal differ in one execution: {first!r}"
    )

    second = _draw(sfn, machine, 0)
    assert second == first, f"a second execution with seed 0 drew {second!r}, the first {first!r}"

    fractional = _draw(sfn, machine, 0.7)
    assert fractional == first, (
        f"seed 0.7 must round down to 0 and draw {first!r}, got {fractional!r}"
    )

    other = _draw(sfn, machine, 5)
    drawn = other.get("given")
    assert isinstance(drawn, float) and 0 <= drawn < 1, f"$random(5) gave {drawn!r}"
    assert drawn != value, f"seed 5 must draw a number other than seed 0's {value!r}, got {drawn!r}"
    assert other.get("literal") == value, (
        f"$random(0) as a literal beside seed 5 must still draw {value!r}: {other!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
