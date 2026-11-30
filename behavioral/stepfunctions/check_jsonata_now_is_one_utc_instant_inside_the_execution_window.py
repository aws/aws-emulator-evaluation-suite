"""jsonata-now-is-one-utc-instant-inside-the-execution-window."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-now-is-one-utc-instant-inside-the-execution-window"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_DELETE_WAIT_S = 420

def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _states_role(ctx) -> str:
    """A role only the Step Functions principal may assume; the Pass-only machine needs no grant."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sfn-clock-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    created = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return created["Role"]["Arn"]


def _gone(sfn, arn: str) -> None:
    """Delete the machine and wait until DescribeStateMachine no longer finds it, so its role
    outlives it; a STANDARD machine can stay DELETING for minutes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _DELETE_WAIT_S
    pause = 2.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still described {_DELETE_WAIT_S}s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _standard_machine(ctx, sfn, definition: dict) -> str:
    """Create a STANDARD machine, retrying while the new role is not yet assumable."""
    role_arn = _states_role(ctx)
    name = ctx.unique_name("sim2real-sfn-clock-")
    pause = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # IAM exposes no readiness signal for a fresh role's trust policy.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda a=arn: _gone(sfn, a), "StateMachineDoesNotExist"))
    return arn


def _finished(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution with ``payload`` and return DescribeExecution once it leaves RUNNING."""
    started = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("run-"), input=json.dumps(payload),
    )
    deadline = time.monotonic() + max(15.0, _time_left(ctx) - 60)
    while True:
        seen = sfn.describe_execution(executionArn=started["executionArn"])
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at the deadline: {seen!r}")
        time.sleep(1)


_ISO_MS_UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $now() with no argument is an ISO 8601 UTC timestamp, the same instant for every call
    in one expression, and that instant falls inside the execution's own start and stop.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    expr = ("{% {'first': $now(), 'second': $now(), 'millis': $toMillis($now()), "
            "'pictured': $now('[Y0001]-[M01]-[D01]T[H01]:[m01]:[s01]', '+0000')} %}")
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "StampNow",
        "States": {"StampNow": {"Type": "Pass", "Output": expr, "End": True}},
    }
    machine = _standard_machine(ctx, sfn, definition)

    done = _finished(ctx, sfn, machine, {})
    assert done["status"] == "SUCCEEDED", (
        f"$now() must evaluate, got {done['status']!r} cause={done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    first = out.get("first")
    assert isinstance(first, str) and _ISO_MS_UTC.fullmatch(first), (
        f"$now() must be an ISO 8601 UTC timestamp with milliseconds, got {first!r}"
    )
    assert out.get("second") == first, (
        f"two $now() calls in one expression differ: {first!r} vs {out.get('second')!r}"
    )
    assert out.get("pictured") == first[:19], (
        f"$now with a UTC picture gave {out.get('pictured')!r}, expected {first[:19]!r}"
    )
    stamped = datetime.fromisoformat(first.replace("Z", "+00:00"))
    assert out.get("millis") == round(stamped.timestamp() * 1000), (
        f"$toMillis($now()) gave {out.get('millis')!r} for the instant {first!r}"
    )
    slack = timedelta(seconds=5)
    window = (done["startDate"] - slack, done["stopDate"] + slack)
    assert window[0] <= stamped <= window[1], (
        f"$now() gave {first!r}, outside the execution window "
        f"{done['startDate'].isoformat()} .. {done['stopDate'].isoformat()}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
