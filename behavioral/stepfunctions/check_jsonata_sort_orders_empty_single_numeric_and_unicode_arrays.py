"""jsonata-sort-orders-empty-single-numeric-and-unicode-arrays."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-sort-orders-empty-single-numeric-and-unicode-arrays"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

def _quiet(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_it


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap
    return max(10.0, min(cap, left - 20.0))


def _gone(sfn, arn: str) -> bool:
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return True
        raise
    return False


def _retire(ctx, arn: str, budget_s: float) -> None:
    """Delete the machine and poll until it is no longer readable."""
    sfn = ctx.client("stepfunctions")
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while not _gone(sfn, arn):
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable {budget_s:.0f} s after its delete")
        time.sleep(2)


def _states_role(ctx, machines: list) -> str:
    """A role Step Functions may assume; it is deleted only once every machine using it is gone."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-jsort-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Description="sim2real role for a Pass-only state machine",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop_role() -> None:
        alive = [a for a in machines if not _gone(sfn, a)]
        if alive:
            raise AssertionError(f"role kept: {len(alive)} state machine(s) still deleting")
        _quiet(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop_role)
    return arn


def _machine(ctx, definition: dict, role_arn: str, machines: list) -> str:
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-jsort-sm-")
    for attempt in range(8):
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
            # a freshly created role's trust policy takes a moment to become assumable
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2**attempt, 10))
    machines.append(arn)
    ctx.on_cleanup(lambda a=arn: _retire(ctx, a, 40.0))
    return arn


def _execute(ctx, sm_arn: str, payload: dict) -> dict:
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn,
        name=ctx.unique_name("sim2real-jsort-run-"),
        input=json.dumps(payload),
    )["executionArn"]
    deadline = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution did not finish in time: {desc['status']!r}")
        time.sleep(1)


def _utf16_order(words: list) -> list:
    """JSONata compares strings by UTF-16 code unit, as JavaScript does."""
    return sorted(words, key=lambda w: w.encode("utf-16-be"))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata `$sort` in a JSONata state keeps an empty and a one-element array as they are, sorts
    numbers by value, and orders strings by UTF-16 code unit, a comparator reversing it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    machines: list = []
    role_arn = _states_role(ctx, machines)
    payload = {
        "none": [],
        "one": ["solo"],
        "nums": [10, -0.5, 0, 2, 1000, 0, -3],
        "words": ["\u00e9", "z", "Z", "a", "\U0001F600", "\uff5a", "ab", "A"],
    }
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Order",
        "States": {
            "Order": {
                "Type": "Pass",
                "Output": {
                    "literal_empty": "{% $sort([]) %}",
                    "none": "{% $sort($states.input.none) %}",
                    "one": "{% $sort($states.input.one) %}",
                    "nums": "{% $sort($states.input.nums) %}",
                    "words": "{% $sort($states.input.words) %}",
                    "desc": "{% $sort($states.input.nums, function($l, $r) { $l < $r }) %}",
                },
                "End": True,
            }
        },
    }
    sm_arn = _machine(ctx, definition, role_arn, machines)
    done = _execute(ctx, sm_arn, payload)
    assert done["status"] == "SUCCEEDED", (
        f"every $sort must evaluate, got {done['status']!r} error={done.get('error')!r} "
        f"cause={done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    expected = {
        "literal_empty": [],
        "none": [],
        "one": ["solo"],
        "nums": sorted(payload["nums"]),
        "words": _utf16_order(payload["words"]),
        "desc": sorted(payload["nums"], reverse=True),
    }
    for key, want in expected.items():
        assert json.dumps(out.get(key)) == json.dumps(want), (
            f"{key}: $sort gave {out.get(key)!r}, expected {want!r}"
        )
    assert payload["words"] != expected["words"], "the input words must start out of order"
    assert expected["words"] != sorted(payload["words"]), (
        "the words must order differently by UTF-16 code unit than by code point"
    )

    _retire(ctx, sm_arn, _wait_s(ctx, 240.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
