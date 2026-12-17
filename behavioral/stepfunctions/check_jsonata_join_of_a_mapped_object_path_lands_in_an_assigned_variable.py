"""jsonata-join-of-a-mapped-object-path-lands-in-an-assigned-variable."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-join-of-a-mapped-object-path-lands-in-an-assigned-variable"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Collect",
    "States": {
        "Collect": {
            "Type": "Pass",
            "Assign": {
                "roster": "{% $join($states.input.crew.name, ', ') %}",
                "badges": "{% $join($states.input.crew.badges, '/') %}",
            },
            "Next": "Publish",
        },
        "Publish": {
            "Type": "Pass",
            "Output": {"roster": "{% $roster %}", "badges": "{% $badges %}"},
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
    role = ctx.unique_name("sim2real-sfnjoin-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfnjoin-"), definition=json.dumps(_DEFINITION),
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


def _assigned(sfn, run_arn: str, state: str) -> dict:
    """The variables the history records as assigned when ``state`` exited."""
    pages = sfn.get_paginator("get_execution_history").paginate(
        executionArn=run_arn, includeExecutionData=True
    )
    for page in pages:
        for event in page["events"]:
            exited = event.get("stateExitedEventDetails")
            if exited and exited["name"] == state:
                return {k: json.loads(v) for k, v in exited.get("assignedVariables", {}).items()}
    raise AssertionError(f"no exit of state {state!r} in the execution history")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$join over a path mapped across an object array joins only the objects that hold the field,
    in array order, flattens nested arrays first, and the joined string reaches a later state.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/workflow-variables.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    arn = _machine(ctx, sfn, iam)

    crew = [
        {"name": "Ana", "badges": ["red", "blue"]},
        {"role": "visitor"},
        {"name": "Bo", "badges": ["green"]},
        {"name": "Cy", "badges": []},
    ]
    many = _execute(ctx, sfn, arn, {"crew": crew})
    assert many["status"] == "SUCCEEDED", (
        f"$join over a mapped path ended {many['status']!r}: {many.get('error')!r} "
        f"{many.get('cause')!r}"
    )
    want = {"roster": "Ana, Bo, Cy", "badges": "red/blue/green"}
    assert json.loads(many["output"]) == want, (
        f"the later state read {many['output']!r}, expected {want!r}"
    )
    recorded = _assigned(sfn, many["executionArn"], "Collect")
    assert recorded == want, f"history recorded assigned variables {recorded!r}, expected {want!r}"

    # One object holding the field maps to a lone string, which $join accepts as one element.
    solo = {"crew": [{"role": "visitor"}, {"name": "Solo", "badges": ["x"]}]}
    lone = _execute(ctx, sfn, arn, solo)
    assert lone["status"] == "SUCCEEDED", (
        f"$join over a single mapped value ended {lone['status']!r}: {lone.get('cause')!r}"
    )
    assert json.loads(lone["output"]) == {"roster": "Solo", "badges": "x"}, (
        f"$join of one mapped value gave {lone['output']!r}, expected roster 'Solo', badges 'x'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
