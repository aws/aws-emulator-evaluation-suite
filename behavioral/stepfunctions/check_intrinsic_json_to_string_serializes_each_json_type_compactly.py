"""intrinsic-json-to-string-serializes-each-json-type-compactly."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-json-to-string-serializes-each-json-type-compactly"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_GONE_ROLE = "NoSuchEntity"
_DEADLINE_S = 90.0
_GONE_WAIT_S = 30.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; anything but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assumable_role(ctx) -> str:
    """A role with no permissions that only Step Functions may assume; Pass states need none."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sfn-intr-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    created = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), _GONE_ROLE))
    return created["Role"]["Arn"]


def _await_gone(sfn, arns: list) -> None:
    """Poll each deleted machine until it is gone or DELETING, so its role outlives it."""
    deadline = time.monotonic() + _GONE_WAIT_S
    pending = list(arns)
    while pending:
        still = []
        for arn in pending:
            try:
                status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
                continue
            # DELETING with every execution finished means nothing runs under the role any more.
            if status != "DELETING":
                still.append(arn)
        pending = still
        if pending and time.monotonic() > deadline:
            raise AssertionError(
                f"{len(pending)} machine(s) still present {_GONE_WAIT_S}s after their delete"
            )
        if pending:
            time.sleep(2)


def _machine(ctx, sfn, role_arn: str, definition: dict, made: list) -> str:
    """Create a STANDARD machine, retrying only while the new role's trust propagates."""
    name = ctx.unique_name("sim2real-sfn-intr-")
    pause = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
            continue
        ctx.on_cleanup(_teardown(
            lambda a=arn: sfn.delete_state_machine(stateMachineArn=a), "StateMachineDoesNotExist"
        ))
        made.append(arn)
        return arn
    raise AssertionError("unreachable: the create loop either returns or raises")


def _finish(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution with ``payload`` and poll DescribeExecution until it leaves RUNNING."""
    execution_arn = sfn.start_execution(
        stateMachineArn=machine_arn,
        name=ctx.unique_name("run-"),
        input=json.dumps(payload),
    )["executionArn"]
    deadline = time.monotonic() + min(_DEADLINE_S, ctx.time_left())
    while True:
        described = sfn.describe_execution(executionArn=execution_arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {_DEADLINE_S}s: {described!r}")
        time.sleep(1)


def _event_types(sfn, execution_arn: str) -> list:
    """Every history event type of the execution, oldest first."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [event["type"] for page in pages for event in page["events"]]


_FIELDS = ("nested", "quoted", "whole", "fraction", "flag", "nothing", "ordered")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.JsonToString returns compact JSON text for every JSON type: arrays, escaped strings
    with non-ASCII kept as is, numbers, booleans, null and objects in their input key order.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _assumable_role(ctx)
    made: list = []
    ctx.on_cleanup(lambda: _await_gone(sfn, made))
    params = {f"{field}.$": f"States.JsonToString($.{field})" for field in _FIELDS}
    definition = {
        "StartAt": "Serialize",
        "States": {"Serialize": {"Type": "Pass", "Parameters": params, "End": True}},
    }
    machine = _machine(ctx, sfn, role_arn, definition, made)
    token = ctx.unique_name("t-")
    payload = {
        "nested": [1, [2, {"inner": None}], token],
        "quoted": f'say "{token}" \\ caf\u00e9',
        "whole": 40,
        "fraction": 0.5,
        "flag": True,
        "nothing": None,
        "ordered": {"zeta": 1, "alpha": {"mid": [False]}, "\u00e9": "\u00fc"},
    }

    done = _finish(ctx, sfn, machine, payload)
    assert done["status"] == "SUCCEEDED", (
        f"States.JsonToString over each JSON type must succeed, got {done['status']!r} "
        f"error={done.get('error')!r} cause={done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    assert sorted(out) == sorted(_FIELDS), f"output keys were {sorted(out)!r}"
    for field in _FIELDS:
        text = out[field]
        expected = json.dumps(payload[field], separators=(",", ":"), ensure_ascii=False)
        assert isinstance(text, str), f"{field}: JsonToString returned a {type(text).__name__}"
        assert text == expected, f"{field}: JsonToString gave {text!r}, expected {expected!r}"
        assert json.loads(text) == payload[field], f"{field}: {text!r} does not parse back"

    history = _event_types(sfn, done["executionArn"])
    assert history[-1] == "ExecutionSucceeded", f"history ends with {history[-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
