"""jsonata-count-of-a-filtered-array-in-a-choice-condition-routes-at-its-threshold."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-count-of-a-filtered-array-in-a-choice-condition-routes-at-its-threshold"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_OPEN = "$count($states.input.orders[status = 'open'])"

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Triage",
    "States": {
        "Triage": {
            "Type": "Choice",
            "Choices": [{"Condition": "{% " + _OPEN + " >= 3 %}", "Next": "Backlog"}],
            "Default": "Steady",
        },
        "Backlog": {
            "Type": "Pass",
            "Output": {"lane": "backlog", "open": "{% " + _OPEN + " %}"},
            "End": True,
        },
        "Steady": {
            "Type": "Pass",
            "Output": {"lane": "steady", "open": "{% " + _OPEN + " %}"},
            "End": True,
        },
    },
}


def _undo(fn, *gone_codes):
    """A cleanup callable: the named not-found codes mean already gone, anything else raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _seconds(ctx, fallback: float) -> float:
    """How long a wait may run: what the runner leaves, at least 15 s."""
    left = ctx.time_left()
    return fallback if left is None else max(15.0, left - 10.0)


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine; done once it is gone, or DELETING with nothing left running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + _seconds(ctx, 90.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine {status} with {len(running)} running execution(s)")
        time.sleep(2)


def _machine(ctx, sfn, iam) -> str:
    """A STANDARD machine run by a fresh role that has no permissions of its own."""
    role = ctx.unique_name("sim2real-sfncount-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfncount-"), definition=json.dumps(_DEFINITION),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            # poll-interval: a new role becomes assumable with no readable signal
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(ctx, sfn, a))
        return arn
    raise AssertionError("unreachable")


def _execute(ctx, sfn, arn: str, payload: dict) -> dict:
    """Start one execution and read it until it leaves RUNNING."""
    run_arn = sfn.start_execution(stateMachineArn=arn, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + _seconds(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution for {payload!r} still RUNNING at its deadline")
        time.sleep(1)


def _entered(sfn, run_arn: str) -> list:
    """The names of the states the execution entered, in history order."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return [
        e["stateEnteredEventDetails"]["name"]
        for page in pages for e in page["events"] if "stateEnteredEventDetails" in e
    ]


def _orders(*statuses: str) -> dict:
    return {"orders": [{"id": f"o{i}", "status": s} for i, s in enumerate(statuses)]}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Choice Condition built on $count of a filtered array takes its rule at exactly the
    threshold and the Default one below it; a lone matching object counts as one.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-choice.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    arn = _machine(ctx, sfn, iam)

    cases = [
        ("three open of five", _orders("open", "closed", "open", "held", "open"), "Backlog", 3),
        ("two open of five", _orders("open", "closed", "closed", "held", "open"), "Steady", 2),
        ("a lone open object", {"orders": {"id": "o0", "status": "open"}}, "Steady", 1),
        ("no order open", _orders("closed", "held"), "Steady", 0),
    ]
    for label, payload, lane_state, count in cases:
        desc = _execute(ctx, sfn, arn, payload)
        assert desc["status"] == "SUCCEEDED", (
            f"{label}: execution ended {desc['status']!r}: {desc.get('error')!r} "
            f"{desc.get('cause')!r}"
        )
        want = {"lane": lane_state.lower(), "open": count}
        got = json.loads(desc["output"])
        assert got == want, f"{label}: output {got!r}, expected {want!r}"
        assert type(got["open"]) is int, f"{label}: $count gave {got['open']!r}, not an integer"
        path = _entered(sfn, desc["executionArn"])
        assert path == ["Triage", lane_state], (
            f"{label}: states entered {path!r}, expected ['Triage', {lane_state!r}]"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
