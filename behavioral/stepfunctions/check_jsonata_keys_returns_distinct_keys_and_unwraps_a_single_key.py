"""jsonata-keys-returns-distinct-keys-and-unwraps-a-single-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-keys-returns-distinct-keys-and-unwraps-a-single-key"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "ListKeys",
    "States": {
        "ListKeys": {
            "Type": "Pass",
            "Output": {
                "orderKeys": "{% $keys($states.input.order) %}",
                "rowKeys": "{% $keys($states.input.rows) %}",
                "loneKey": "{% $keys($states.input.single) %}",
            },
            "End": True,
        }
    },
}

_INPUT = {
    "order": {"sku": "A-17", "qty": 3, "gift": False},
    "rows": [{"id": 1, "tag": "x"}, {"id": 2, "tag": "y", "rush": True}],
    "single": {"only": 0},
}


def _undo_unless_gone(undo, *gone_codes):
    """Cleanup that calls ``undo``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-keys-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_STATES),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _state_machine(ctx, role_arn: str) -> str:
    """Create the machine; a new role can take seconds before Step Functions may assume it."""
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-sfn-keys-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(_DEFINITION),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _undo_unless_gone(
            lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist"
        )
    )
    return arn


def _run_to_end(ctx, sm_arn: str, payload: dict) -> dict:
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("run-"), input=json.dumps(payload)
    )["executionArn"]
    left = ctx.time_left() or 120.0
    deadline = time.monotonic() + max(15.0, min(90.0, left - 30.0))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)


def _history(ctx, exec_arn: str) -> list:
    pages = ctx.client("stepfunctions").get_paginator("get_execution_history").paginate(
        executionArn=exec_arn
    )
    return [event for page in pages for event in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $keys returns an object's keys, the de-duplicated union of keys over an array of
    objects, and, for a one-key object, the key itself as a string rather than a one-item array.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sm_arn = _state_machine(ctx, _execution_role(ctx))
    desc = _run_to_end(ctx, sm_arn, _INPUT)
    assert desc["status"] == "SUCCEEDED", (
        f"status {desc['status']!r}, error {desc.get('error')!r}, cause {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])

    order_keys = out.get("orderKeys")
    assert isinstance(order_keys, list) and sorted(order_keys) == sorted(_INPUT["order"]), (
        f"$keys of a three-key object gave {order_keys!r}"
    )
    row_keys = out.get("rowKeys")
    assert isinstance(row_keys, list) and sorted(row_keys) == ["id", "rush", "tag"], (
        f"$keys over two objects sharing 'id' and 'tag' gave {row_keys!r}, not each key once"
    )
    assert out.get("loneKey") == "only", (
        f"$keys of a one-key object gave {out.get('loneKey')!r}, expected the bare string 'only'"
    )
    assert set(out) == {"orderKeys", "rowKeys", "loneKey"}, f"output fields {sorted(out)!r}"

    events = _history(ctx, desc["executionArn"])
    exited = [e for e in events if e["type"] == "PassStateExited"]
    assert len(exited) == 1, f"expected one PassStateExited event, got {len(exited)}"
    details = exited[0]["stateExitedEventDetails"]
    assert details["name"] == "ListKeys", f"exited state {details['name']!r}"
    assert json.loads(details["output"]) == out, (
        f"state output {details['output']!r} differs from the execution output {out!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
