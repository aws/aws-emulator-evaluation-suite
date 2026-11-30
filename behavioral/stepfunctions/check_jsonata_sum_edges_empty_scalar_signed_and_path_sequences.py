"""jsonata-sum-edges-empty-scalar-signed-and-path-sequences."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-sum-edges-empty-scalar-signed-and-path-sequences"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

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


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s: float, floor_s: float = 15.0) -> float:
    """A wait bound under what the runner still allows, never below ``floor_s``."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 20.0))


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and wait until it is gone, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + _budget(ctx, 240.0, 5.0)
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine still described after its delete: "
                                 f"{sfn.describe_state_machine(stateMachineArn=arn)['status']!r}")
        time.sleep(1)


def _machine(ctx, definition: dict) -> str:
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sumrole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sum-")
    # A just-created role is refused until IAM has propagated it; no API reports when it has.
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _drop_machine(ctx, sfn, a))
    return arn


def _finish(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution and poll it to a terminal status."""
    exe = sfn.start_execution(
        stateMachineArn=machine_arn,
        name=ctx.unique_name("sum-"),
        input=json.dumps(payload),
    )["executionArn"]
    ctx.on_cleanup(
        _teardown(lambda e=exe: sfn.stop_execution(executionArn=e), "ExecutionDoesNotExist")
    )
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=exe)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $sum returns 0 for an empty array, the value itself for one element or a bare number,
    an exact signed total, the total of a path sequence, and undefined for an absent argument.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Totals",
        "States": {
            "Totals": {
                "Type": "Pass",
                "Output": {
                    "empty": "{% $sum($states.input.empty) %}",
                    "zeros": "{% $sum($states.input.zeros) %}",
                    "single": "{% $sum($states.input.single) %}",
                    "bare": "{% $sum($states.input.bare) %}",
                    "signed": "{% $sum($states.input.signed) %}",
                    "literal": "{% $sum([1.5, 2.25]) %}",
                    "path": "{% $sum($states.input.lines.qty) %}",
                    "onePath": "{% $sum($states.input.oneLine.qty) %}",
                    "absent": "{% $exists($sum($states.input.missing)) %}",
                },
                "End": True,
            }
        },
    }
    machine = _machine(ctx, definition)
    payload = {
        "empty": [],
        "zeros": [0, 0, 0],
        "single": [7],
        "bare": 7,
        "signed": [-2.5, 2.5, -4, 10],
        "lines": [{"qty": 3}, {"qty": 4}, {"qty": 5}],
        "oneLine": [{"qty": 9}],
    }
    desc = _finish(ctx, sfn, machine, payload)
    assert desc["status"] == "SUCCEEDED", (
        f"the $sum execution ended {desc['status']!r}: "
        f"{desc.get('error')!r} {desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])
    want = {
        "empty": 0,
        "zeros": 0,
        "single": 7,
        "bare": 7,
        "signed": 6,
        "literal": 3.75,
        "path": 12,
        "onePath": 9,
        "absent": False,
    }
    assert got == want, f"$sum results were {got!r}, expected {want!r}"
    assert got["absent"] is False, f"$exists over an absent $sum gave {got['absent']!r}"
    # Python equates 0 with False, so the JSON type of the empty totals is checked on its own.
    kinds = {k: type(got[k]).__name__ for k in ("empty", "zeros")}
    assert kinds == {"empty": "int", "zeros": "int"}, f"empty totals had JSON types {kinds!r}"

    # The same machine follows a changed input, so the totals are computed rather than stored.
    payload2 = dict(payload, single=[-7], bare=0, lines=[{"qty": 100}, {"qty": -1}])
    desc2 = _finish(ctx, sfn, machine, payload2)
    assert desc2["status"] == "SUCCEEDED", f"the second execution ended {desc2['status']!r}"
    got2 = json.loads(desc2["output"])
    assert (got2["single"], got2["bare"], got2["path"]) == (-7, 0, 99), (
        f"second-input totals were single={got2.get('single')!r} bare={got2.get('bare')!r} "
        f"path={got2.get('path')!r}, expected -7, 0 and 99"
    )

    # Deleted here, inside the body's budget, so the role is removed only once the machine is gone.
    _drop_machine(ctx, sfn, machine)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
