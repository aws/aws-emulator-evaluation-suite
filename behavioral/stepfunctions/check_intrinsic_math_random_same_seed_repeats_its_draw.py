"""intrinsic-math-random-same-seed-repeats-its-draw."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-math-random-same-seed-repeats-its-draw"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _budget(ctx, reserve_s, cap_s, floor_s) -> float:
    """Seconds a wait may take: what the runner leaves less ``reserve_s``, within its floor and cap."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - reserve_s))


def _drop_machine(ctx, sfn, arn) -> None:
    """Delete the machine, then wait until it reads as deleting or gone with nothing running.

    Every execution here was polled to a terminal status, so once the delete is accepted no
    execution assumes the role and the role's own teardown may follow.
    """
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _budget(ctx, 5.0, 60.0, 10.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
            running = sfn.list_executions(
                stateMachineArn=arn, statusFilter="RUNNING", maxResults=1,
            )["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"state machine reads {status!r} with {len(running)} running execution(s) "
                "after its delete"
            )
        time.sleep(2)


def _pass_machine(ctx, parameters) -> str:
    """A STANDARD machine of one Pass state whose Parameters hold ``parameters``."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-intr-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    definition = json.dumps({
        "StartAt": "Eval",
        "States": {"Eval": {"Type": "Pass", "Parameters": parameters, "End": True}},
    })
    name = ctx.unique_name("sim2real-sfn-intr-")
    # A role IAM just created can be refused as not assumable until it propagates.
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=arn: _drop_machine(ctx, sfn, a))
    return arn


def _execute(ctx, machine_arn, document) -> dict:
    """Start one execution with ``document`` as input and poll it to a terminal status."""
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps(document),
    )["executionArn"]
    deadline = time.monotonic() + _budget(ctx, 30.0, 90.0, 15.0)
    while True:
        seen = sfn.describe_execution(executionArn=exec_arn)
        if seen["status"] in _TERMINAL:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {seen['status']!r} at its deadline")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.MathRandom with the same seed returns the same integer in range, across fields and
    executions, distinct seeds over a wide range do not all draw one value, and a range of one
    value returns that value with or without a seed.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    other_seeds = (732, 733, 734, 735)
    parameters = {
        "fromPath.$": "States.MathRandom($.low, $.high, $.seed)",
        "fromLiteral.$": "States.MathRandom($.low, $.high, 731)",
        "unseeded.$": "States.MathRandom($.low, $.high)",
        "onlyValue.$": "States.MathRandom(5, 6)",
        "onlySeeded.$": "States.MathRandom(5, 6, 731)",
    }
    for seed in other_seeds:
        parameters[f"seed{seed}.$"] = f"States.MathRandom($.low, $.high, {seed})"
    machine = _pass_machine(ctx, parameters)
    low, high = 1, 1000000
    draws = []
    by_seed = {}
    for _ in range(2):
        done = _execute(ctx, machine, {"low": low, "high": high, "seed": 731})
        assert done["status"] == "SUCCEEDED", (
            f"the seeded draw must succeed, got {done['status']!r} "
            f"error={done.get('error')!r} cause={done.get('cause')!r}"
        )
        out = json.loads(done["output"])
        for seed in other_seeds:
            by_seed.setdefault(seed, []).append(out[f"seed{seed}"])
        for key in ("fromPath", "fromLiteral", "unseeded", *(f"seed{s}" for s in other_seeds)):
            value = out[key]
            assert isinstance(value, int) and low <= value < high, (
                f"{key} must be an integer in [{low}, {high}), got {value!r}"
            )
        assert out["onlyValue"] == 5 and out["onlySeeded"] == 5, (
            f"MathRandom(5, 6) has the one value 5 (end exclusive), got "
            f"{out['onlyValue']!r} unseeded and {out['onlySeeded']!r} seeded"
        )
        draws.extend((out["fromPath"], out["fromLiteral"]))
    assert len(set(draws)) == 1, (
        f"seed 731 must repeat one value in every field and execution, got {draws!r}"
    )
    for seed, seen in by_seed.items():
        assert len(set(seen)) == 1, f"seed {seed} must repeat its draw across executions, got {seen!r}"
    distinct = {draws[0], *(seen[0] for seen in by_seed.values())}
    assert len(distinct) > 1, (
        f"seeds 731 to 735 over [{low}, {high}) must not all draw one value, got {sorted(distinct)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
