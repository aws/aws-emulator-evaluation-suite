"""jsonata-now-non-string-picture-fails-execution-rejected."""

from __future__ import annotations

import json
import re
import time
from datetime import timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-now-non-string-picture-fails-execution-rejected"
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

_STATE = "Stamp"
_DAY_PICTURE = "[Y0001]-[M01]-[D01]"
_QUERY_ERROR = "States.QueryEvaluationError"
_ISO_MILLIS_UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")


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
    name = ctx.unique_name("sim2real-jnow-role-")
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
    name = ctx.unique_name("sim2real-jnow-sm-")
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
        name=ctx.unique_name("sim2real-jnow-run-"),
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


def _history(ctx, exec_arn: str) -> list:
    pages = ctx.client("stepfunctions").get_paginator("get_execution_history")
    return [e for page in pages.paginate(executionArn=exec_arn) for e in page["events"]]


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """JSONata `$now` formats the live clock with a string picture, and a number in the picture
    argument fails the execution with States.QueryEvaluationError at that state, emitting nothing.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    machines: list = []
    role_arn = _states_role(ctx, machines)
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {
            _STATE: {
                "Type": "Pass",
                "Output": {
                    "day": "{% $now($states.input.picture) %}",
                    "iso": "{% $now() %}",
                },
                "End": True,
            }
        },
    }
    sm_arn = _machine(ctx, definition, role_arn, machines)

    good = _execute(ctx, sm_arn, {"picture": _DAY_PICTURE})
    assert good["status"] == "SUCCEEDED", (
        f"a string picture must evaluate, got {good['status']!r} error={good.get('error')!r}"
    )
    out = json.loads(good["output"])
    start = good["startDate"].astimezone(timezone.utc)
    stop = good["stopDate"].astimezone(timezone.utc)
    days = {start.strftime("%Y-%m-%d"), stop.strftime("%Y-%m-%d")}
    assert out["day"] in days, (
        f"$now with {_DAY_PICTURE!r} gave {out['day']!r}, expected one of {sorted(days)!r}"
    )
    assert _ISO_MILLIS_UTC.fullmatch(out["iso"]), (
        f"$now() gave {out['iso']!r}, expected an ISO-8601 UTC stamp with milliseconds and a Z"
    )
    assert out["iso"][:10] in days, (
        f"$now() gave {out['iso']!r}, expected its UTC date to be one of {sorted(days)!r}"
    )

    bad = _execute(ctx, sm_arn, {"picture": 7})
    assert bad["status"] == "FAILED", (
        f"a number as the picture must fail the execution, got {bad['status']!r} "
        f"output={bad.get('output')!r}"
    )
    assert bad.get("error") == _QUERY_ERROR, f"expected {_QUERY_ERROR!r}, got {bad.get('error')!r}"
    assert "output" not in bad, (
        f"a failed evaluation must emit no output, got {bad.get('output')!r}"
    )

    events = _history(ctx, bad["executionArn"])
    types = [e["type"] for e in events]
    assert "PassStateExited" not in types and "ExecutionSucceeded" not in types, (
        f"the failing state must not exit normally: {types!r}"
    )
    failed = [e["evaluationFailedEventDetails"] for e in events if e["type"] == "EvaluationFailed"]
    assert len(failed) == 1, f"expected one EvaluationFailed event, got {types!r}"
    assert (failed[0]["error"], failed[0]["state"]) == (_QUERY_ERROR, _STATE), (
        f"EvaluationFailed names {failed[0]['error']!r} at {failed[0]['state']!r}"
    )
    assert types[-1] == "ExecutionFailed", f"history must end in ExecutionFailed: {types!r}"

    _retire(ctx, sm_arn, _wait_s(ctx, 240.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
