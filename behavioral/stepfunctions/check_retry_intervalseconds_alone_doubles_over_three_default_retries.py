"""retry-intervalseconds-alone-doubles-over-three-default-retries."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-intervalseconds-alone-doubles-over-three-default-retries"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_ERROR = "Defaults.Probe"
_INTERVAL_SECONDS = 5
# Documented defaults when a retrier omits them: MaxAttempts 3 and BackoffRate 2.0.
_DEFAULT_ATTEMPTS = 3
_DEFAULT_RATE = 2.0
_RATIO_LOW = 1.5
_RATIO_HIGH = 3.0
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _definition() -> str:
    """A Parallel state whose only branch fails, under a retrier naming only IntervalSeconds."""
    retrier = {"ErrorEquals": [_ERROR], "IntervalSeconds": _INTERVAL_SECONDS}
    branch = {"StartAt": "Boom", "States": {"Boom": {"Type": "Fail", "Error": _ERROR}}}
    return json.dumps({"StartAt": "Fanout", "States": {
        "Fanout": {"Type": "Parallel", "Branches": [branch], "Retry": [retrier], "End": True}}})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 20.0)))


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and wait until describe reports it DELETING or gone, so the role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    until = _deadline(ctx, 60.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > until:
            raise AssertionError(f"the state machine was still {status!r} after its delete")
        time.sleep(2)


def _create(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, backing off only while the fresh role is not yet assumable."""
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _drop_machine(ctx, sfn, a), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _finish(ctx, sfn, execution_arn: str) -> dict:
    until = _deadline(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > until:
            raise AssertionError("the execution was still RUNNING when the wait ran out")
        time.sleep(2)


def _branch_failures(sfn, execution_arn: str) -> list:
    """When each attempt's Fail state was entered, oldest first."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    events = [e for page in pages for e in page["events"]]
    return [e["timestamp"] for e in sorted(events, key=lambda e: e["id"]) if e["type"] == "FailStateEntered"]


# timing:real-time — workflow: 35 s https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A retrier that sets only IntervalSeconds retries three times and doubles each wait, the
    documented MaxAttempts and BackoffRate defaults, and the stored definition adds neither field.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-defaults-")[:64]
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine = _create(ctx, sfn, ctx.unique_name("sim2real-retry-defaults-"), _definition(), role_arn)
    stored = json.loads(sfn.describe_state_machine(stateMachineArn=machine)["definition"])
    retrier = stored["States"]["Fanout"]["Retry"][0]
    assert retrier == {"ErrorEquals": [_ERROR], "IntervalSeconds": _INTERVAL_SECONDS}, (
        f"the stored retrier must hold only what was sent; got {retrier!r}")

    execution = sfn.start_execution(stateMachineArn=machine, input="{}")["executionArn"]
    final = _finish(ctx, sfn, execution)
    assert (final["status"], final.get("error")) == ("FAILED", _ERROR), (
        f"retries exhausted must fail the run with {_ERROR!r}; got "
        f"status={final['status']!r} error={final.get('error')!r}")
    failures = _branch_failures(sfn, execution)
    assert len(failures) == _DEFAULT_ATTEMPTS + 1, (
        f"an omitted MaxAttempts must retry {_DEFAULT_ATTEMPTS} times, {_DEFAULT_ATTEMPTS + 1} runs "
        f"in all; history shows {len(failures)} Fail state entries")
    waits = [(b - a).total_seconds() for a, b in zip(failures, failures[1:])]
    nominal = [_INTERVAL_SECONDS * _DEFAULT_RATE ** n for n in range(_DEFAULT_ATTEMPTS)]
    early = [(w, n) for w, n in zip(waits, nominal) if w < n]
    assert not early, f"no retry may start before IntervalSeconds x 2.0^n {nominal!r}; observed {waits!r}"
    ratios = [b / a for a, b in zip(waits, waits[1:])]
    assert all(_RATIO_LOW <= r <= _RATIO_HIGH for r in ratios), (
        f"each wait must be about double the one before it ({_RATIO_LOW} to {_RATIO_HIGH} times); "
        f"observed waits {waits!r}, ratios {ratios!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
