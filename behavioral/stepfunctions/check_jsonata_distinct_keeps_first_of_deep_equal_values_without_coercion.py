"""jsonata-distinct-keeps-first-of-deep-equal-values-without-coercion."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-distinct-keeps-first-of-deep-equal-values-without-coercion"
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
    name = ctx.unique_name("sim2real-jdist-role-")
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
    name = ctx.unique_name("sim2real-jdist-sm-")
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
        name=ctx.unique_name("sim2real-jdist-run-"),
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata `$distinct` in a JSONata state keeps empty and one-element arrays, drops deep-equal
    duplicates in first-seen order, and never merges 0, false, "0" and null or unnormalised text.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    machines: list = []
    role_arn = _states_role(ctx, machines)
    precomposed, combining = "\u00e9", "e\u0301"
    payload = {
        "none": [],
        "one": ["x"],
        "scalars": [0, 0, False, "0", None, 0, False, None],
        "words": [precomposed, combining, precomposed, "\U0001F600", "\U0001F600", "E"],
        "objs": [{"a": 1, "b": 2}, {"b": 2, "a": 1}, {"a": 1}],
    }
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Dedupe",
        "States": {
            "Dedupe": {
                "Type": "Pass",
                "Output": {
                    "literal_empty": "{% $distinct([]) %}",
                    "none": "{% $distinct($states.input.none) %}",
                    "one": "{% $distinct($states.input.one) %}",
                    "scalars": "{% $distinct($states.input.scalars) %}",
                    "words": "{% $distinct($states.input.words) %}",
                    "objs": "{% $distinct($states.input.objs) %}",
                },
                "End": True,
            }
        },
    }
    sm_arn = _machine(ctx, definition, role_arn, machines)
    done = _execute(ctx, sm_arn, payload)
    assert done["status"] == "SUCCEEDED", (
        f"every $distinct must evaluate, got {done['status']!r} error={done.get('error')!r} "
        f"cause={done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    expected = {
        "literal_empty": [],
        "none": [],
        "one": ["x"],
        "scalars": [0, False, "0", None],
        "words": [precomposed, combining, "\U0001F600", "E"],
        "objs": [{"a": 1, "b": 2}, {"a": 1}],
    }
    for key, want in expected.items():
        # json text keeps 0 apart from false, which Python equality would merge; unsorted keys
        # tell the first of two deep-equal objects from the later one by their member order
        got = json.dumps(out.get(key))
        assert got == json.dumps(want), (
            f"{key}: $distinct gave {got}, expected {json.dumps(want)}"
        )

    _retire(ctx, sm_arn, _wait_s(ctx, 240.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
