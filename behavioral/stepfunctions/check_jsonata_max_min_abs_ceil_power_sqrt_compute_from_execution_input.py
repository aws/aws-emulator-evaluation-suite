"""jsonata-max-min-abs-ceil-power-sqrt-compute-from-execution-input."""
from __future__ import annotations

import json
import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-max-min-abs-ceil-power-sqrt-compute-from-execution-input"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_STATE = "Compute"
_FIELDS = {
    "max": "$max($states.input.nums)",
    "min": "$min($states.input.nums)",
    "minScalar": "$min($states.input.base)",
    "maxEmpty": "[$max([])]",
    "abs": "$abs($states.input.neg)",
    "ceilNeg": "$ceil($states.input.neg)",
    "ceilPos": "$ceil($states.input.frac)",
    "pow": "$power($states.input.base, $states.input.exp)",
    "powHalf": "$power($states.input.square, 0.5)",
    "powNeg": "$power($states.input.base, -2)",
    "sqrt": "$sqrt($states.input.square)",
    "sqrtIrr": "$sqrt($states.input.base)",
}


def _bounded(ctx, cap_s: float) -> float:
    """A wait no longer than ``cap_s`` and never past what the runner leaves the check."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 25.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll until it no longer describes as ACTIVE, before its role goes."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    stop = time.monotonic() + _bounded(ctx, 40.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # Every execution has ended, so a DELETING machine runs nothing that assumes the role.
        if status == "DELETING":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"deleted state machine still reads {status!r}")
        time.sleep(2)


def _machine(ctx, sfn, output) -> str:
    """A STANDARD JSONata machine of one Pass state, under its own permissionless role."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfnmath-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Pass", "Output": output, "End": True}},
    }
    name = ctx.unique_name("sim2real-sfnmath-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # A fresh role is not assumable by Step Functions until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(lambda a=arn: _retire_machine(ctx, sfn, a))
        return arn
    raise AssertionError("the execution role was never accepted")


def _finish(ctx, sfn, machine: str, payload: dict) -> tuple[dict, list]:
    """Start one execution, poll it to a terminal status, and return it with its history types."""
    run_arn = sfn.start_execution(
        stateMachineArn=machine, name=ctx.unique_name("calc-"), input=json.dumps(payload),
    )["executionArn"]
    stop = time.monotonic() + _bounded(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] in _TERMINAL:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return desc, [e for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $max, $min, $abs, $ceil, $power and $sqrt evaluate over the execution input to the
    IEEE values JSONata defines, $min of a lone number is that number and $max of [] is undefined.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _machine(ctx, sfn, {k: "{% " + v + " %}" for k, v in _FIELDS.items()})

    # A per-run operand set, at least 1 so no rounding lands on negative zero.
    seed = 1 + sum(map(ord, ctx.unique_name("n-"))) % 97
    nums = [seed + 3, -(seed + 0.5), seed / 4, 2 * seed + 1]
    payload = {"nums": nums, "base": 2 + seed % 5, "exp": 3 + seed % 4,
               "neg": -(seed + 0.75), "frac": seed + 0.125, "square": (seed + 2) ** 2}
    desc, events = _finish(ctx, sfn, machine, payload)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])
    base, square = payload["base"], payload["square"]
    want = {
        "max": max(nums),
        "min": min(nums),
        "minScalar": base,
        "maxEmpty": [],
        "abs": seed + 0.75,
        "ceilNeg": math.ceil(payload["neg"]),
        "ceilPos": seed + 1,
        "pow": base ** payload["exp"],
        "powHalf": seed + 2,
        "powNeg": base ** -2,
        "sqrt": seed + 2,
        "sqrtIrr": math.sqrt(base),
    }
    for key, expected in want.items():
        assert key in got and got[key] == expected, (
            f"{_FIELDS[key]} over {payload!r} gave {got.get(key, '<absent>')!r}, expected {expected!r}"
        )
    assert set(got) == set(want), f"output keys {sorted(got)!r}, expected {sorted(want)!r}"
    exited = [e["stateExitedEventDetails"] for e in events if e["type"] == "PassStateExited"]
    assert len(exited) == 1 and json.loads(exited[0]["output"]) == got, (
        f"the Pass state's exited output {exited!r} differs from the execution output"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
