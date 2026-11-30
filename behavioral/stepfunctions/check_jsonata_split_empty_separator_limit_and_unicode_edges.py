"""jsonata-split-empty-separator-limit-and-unicode-edges."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-split-empty-separator-limit-and-unicode-edges"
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
    name = ctx.unique_name("sim2real-jsplit-role-")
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
    name = ctx.unique_name("sim2real-jsplit-sm-")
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
        name=ctx.unique_name("sim2real-jsplit-run-"),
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
    """JSONata `$split` in a JSONata state keeps empty fields, splits an empty string into one empty
    field, splits per character on an empty separator, truncates at a limit and takes unicode.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    machines: list = []
    role_arn = _states_role(ctx, machines)
    payload = {
        "blank": "",
        "csv": ",a,,b,",
        "arrows": "x\u2192y\u2192\u017e",
        "word": "n\u00e9",
        "plain": "abc",
    }
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Cut",
        "States": {
            "Cut": {
                "Type": "Pass",
                "Output": {
                    "blank": "{% $split($states.input.blank, ',') %}",
                    "csv": "{% $split($states.input.csv, ',') %}",
                    "limit0": "{% $split($states.input.csv, ',', 0) %}",
                    "limit2": "{% $split($states.input.csv, ',', 2) %}",
                    "arrows": "{% $split($states.input.arrows, '\u2192') %}",
                    "chars": "{% $split($states.input.word, '') %}",
                    "absent": "{% $split($states.input.plain, '|') %}",
                },
                "End": True,
            }
        },
    }
    sm_arn = _machine(ctx, definition, role_arn, machines)
    done = _execute(ctx, sm_arn, payload)
    assert done["status"] == "SUCCEEDED", (
        f"every $split must evaluate, got {done['status']!r} error={done.get('error')!r} "
        f"cause={done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    fields = payload["csv"].split(",")
    expected = {
        "blank": [""],
        "csv": fields,
        "limit0": [],
        "limit2": fields[:2],
        "arrows": payload["arrows"].split("\u2192"),
        "chars": list(payload["word"]),
        "absent": [payload["plain"]],
    }
    for key, want in expected.items():
        assert out.get(key) == want, f"{key}: $split gave {out.get(key)!r}, expected {want!r}"

    _retire(ctx, sm_arn, _wait_s(ctx, 240.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
