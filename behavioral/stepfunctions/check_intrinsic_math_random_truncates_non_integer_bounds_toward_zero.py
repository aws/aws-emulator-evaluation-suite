"""intrinsic-math-random-truncates-non-integer-bounds-toward-zero."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-math-random-truncates-non-integer-bounds-toward-zero"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_DRAWS = 30
_STATES_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_ENDED = frozenset({"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"})


def _swallow_missing(call, *missing):
    """A cleanup running ``call``; only the listed not-found codes mean it is already gone."""

    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _limit(ctx, most: float) -> float:
    """How long one wait may run: at most ``most``, and within what the runner has left."""
    left = ctx.time_left()
    return most if left is None else max(10.0, min(most, left - 25.0))


def _assumable_role(ctx) -> str:
    """A role Step Functions may assume; Pass states need no permissions, so it has none."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-mrtrunc-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_STATES_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _remove_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and wait until it reads DELETING or is gone, before its role goes."""
    _swallow_missing(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                     "StateMachineDoesNotExist")()
    deadline = time.monotonic() + _limit(ctx, 50.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still reads {status!r} after its delete")
        time.sleep(2)


def _create_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    name = ctx.unique_name("sim2real-sfn-mrtrunc-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            # IAM may not yet let Step Functions assume a role created moments ago.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _remove_machine(ctx, sfn, a))
        return arn
    raise AssertionError("state machine was never created")


def _halt_if_running(sfn, arn: str) -> None:
    try:
        if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
            raise


def _run_to_end(ctx, sfn, machine: str, document: dict) -> dict:
    """Start one execution with ``document`` and return its description once it has ended."""
    arn = sfn.start_execution(stateMachineArn=machine, name=ctx.unique_name("mrt-"),
                              input=json.dumps(document))["executionArn"]
    ctx.on_cleanup(lambda a=arn: _halt_if_running(sfn, a))
    deadline = time.monotonic() + _limit(ctx, 90.0)
    while True:
        seen = sfn.describe_execution(executionArn=arn)
        if seen["status"] in _ENDED:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {seen['status']!r} when its wait ran out")
        time.sleep(1)


def _values(out: dict, prefix: str) -> list:
    return [out[f"{prefix}{i:02d}"] for i in range(_DRAWS)]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.MathRandom drops the fraction of non-integer bounds (toward zero): (4.6, 6.4) draws
    only 4 and 5, (-2.6, -1.4) only -2, while integer bounds (5, 7) draw 5 and 6, end exclusive.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _assumable_role(ctx)
    params = {}
    for prefix, low, high in (("pos", "posLow", "posHigh"), ("neg", "negLow", "negHigh"),
                              ("int", "intLow", "intHigh")):
        for i in range(_DRAWS):
            params[f"{prefix}{i:02d}.$"] = f"States.MathRandom($.{low}, $.{high})"
    definition = {"StartAt": "Draw",
                  "States": {"Draw": {"Type": "Pass", "Parameters": params, "End": True}}}
    machine = _create_machine(ctx, sfn, role_arn, definition)

    bounds = {"posLow": 4.6, "posHigh": 6.4, "negLow": -2.6, "negHigh": -1.4,
              "intLow": 5, "intHigh": 7}
    done = _run_to_end(ctx, sfn, machine, bounds)
    assert done["status"] == "SUCCEEDED", (
        f"draws must succeed, got {done['status']!r} error={done.get('error')!r} "
        f"cause={done.get('cause')!r}")
    out = json.loads(done["output"])
    assert sorted(out) == sorted(k[:-2] for k in params), f"output keys were {sorted(out)!r}"

    every = _values(out, "pos") + _values(out, "neg") + _values(out, "int")
    not_int = [v for v in every if type(v) is not int]
    assert not not_int, f"every draw must be a JSON integer, got {not_int[:5]!r}"

    pos = _values(out, "pos")
    assert set(pos) == {4, 5}, (
        f"MathRandom(4.6, 6.4) truncates to the range [4, 6), so 30 draws hold 4 and 5 only; "
        f"got the values {sorted(set(pos))!r}")
    neg = _values(out, "neg")
    assert set(neg) == {-2}, (
        f"MathRandom(-2.6, -1.4) truncates toward zero to [-2, -1), whose only integer is -2; "
        f"got the values {sorted(set(neg))!r}")
    whole = _values(out, "int")
    assert set(whole) == {5, 6}, (
        f"MathRandom(5, 7) draws from [5, 7), so 30 draws hold 5 and 6 only; "
        f"got the values {sorted(set(whole))!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
