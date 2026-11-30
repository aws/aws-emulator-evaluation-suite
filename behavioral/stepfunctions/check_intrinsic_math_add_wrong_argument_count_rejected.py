"""intrinsic-math-add-wrong-argument-count-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-math-add-wrong-argument-count-rejected"
GROUP = "intrinsics"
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

# One Pass state per arity; a Choice on $.arity routes each execution to exactly one of them.
_ADDERS = {
    "AddTwo": "States.MathAdd($.left, $.right)",
    "AddOne": "States.MathAdd($.left)",
    "AddThree": "States.MathAdd($.left, $.right, $.left)",
    "AddNone": "States.MathAdd()",
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _definition() -> str:
    states = {
        "Route": {
            "Type": "Choice",
            "Choices": [
                {"Variable": "$.arity", "StringEquals": state, "Next": state} for state in _ADDERS
            ],
            "Default": "AddTwo",
        }
    }
    for state, expr in _ADDERS.items():
        states[state] = {"Type": "Pass", "Parameters": {"total.$": expr}, "End": True}
    return json.dumps({"StartAt": "Route", "States": states})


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


def _absent(sfn, arn: str) -> bool:
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return True
        raise
    return False


def _delete_and_await(sfn, arn: str, budget_s: float) -> None:
    """Delete the state machine and poll describe until it no longer finds it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while not _absent(sfn, arn):
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still described {budget_s:.0f} s after its delete")
        time.sleep(2)


def _delete_role_after(iam, sfn, role_name: str, machines: list) -> None:
    """Delete the role only once every state machine created with it is gone."""
    deadline = time.monotonic() + 40
    for arn in machines:
        while not _absent(sfn, arn):
            if time.monotonic() > deadline:
                raise AssertionError("a state machine was still deleting, so its role was kept")
            time.sleep(2)
    iam.delete_role(RoleName=role_name)


def _build_machine(ctx, sfn, role_arn: str) -> str:
    """Create the adder machine, retrying only while the fresh role is not assumable."""
    name = ctx.unique_name("sim2real-adder-")
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=_definition(),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _settle(ctx, sfn, execution_arn: str) -> dict:
    """Describe the execution until it leaves RUNNING."""
    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)


def _events(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [e for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.MathAdd takes exactly two arguments: a definition calling it with zero, one or three
    is accepted, but the execution fails with States.Runtime in that state while two succeed.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-adder-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(
        _teardown(lambda: _delete_role_after(iam, sfn, role_name, machines), "NoSuchEntity")
    )

    machine_arn = _build_machine(ctx, sfn, role_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: sfn.delete_state_machine(stateMachineArn=machine_arn),
            "StateMachineDoesNotExist",
        )
    )
    machines.append(machine_arn)

    left, right = 1234, -59
    started = {
        state: sfn.start_execution(
            stateMachineArn=machine_arn,
            input=json.dumps({"arity": state, "left": left, "right": right}),
        )["executionArn"]
        for state in _ADDERS
    }

    control = _settle(ctx, sfn, started["AddTwo"])
    assert control["status"] == "SUCCEEDED", (
        f"two-argument MathAdd ended {control['status']!r}: error={control.get('error')!r} "
        f"cause={control.get('cause')!r}"
    )
    total = json.loads(control["output"])
    assert total == {"total": left + right}, f"expected total {left + right}, got {total!r}"

    for state in ("AddOne", "AddThree", "AddNone"):
        expr = _ADDERS[state]
        desc = _settle(ctx, sfn, started[state])
        assert desc["status"] == "FAILED", (
            f"{expr} ended {desc['status']!r} with output {desc.get('output')!r}, expected FAILED"
        )
        events = _events(sfn, started[state])
        entered = [e for e in events if e["type"] == "PassStateEntered"]
        assert [e["stateEnteredEventDetails"]["name"] for e in entered] == [state], (
            f"Pass states entered for {state}: {[e['stateEnteredEventDetails'] for e in entered]!r}"
        )
        cause = (
            f"An error occurred while executing the state '{state}' (entered at the event id "
            f"#{entered[0]['id']}). There was an error while evaluating the intrinsic function: "
            f"{expr}. Invalid arguments in States.MathAdd"
        )
        assert (desc.get("error"), desc.get("cause")) == ("States.Runtime", cause), (
            f"{expr}: expected ('States.Runtime', {cause!r}), "
            f"got {(desc.get('error'), desc.get('cause'))!r}"
        )
        assert desc.get("output") is None, f"{expr} still produced output {desc.get('output')!r}"
        exited = [e for e in events if e["type"] == "PassStateExited"]
        assert exited == [], f"{state} exited despite the failed intrinsic: {exited!r}"
        failed = [e for e in events if e["type"] == "ExecutionFailed"]
        assert len(failed) == 1 and failed[0]["executionFailedEventDetails"]["error"] == (
            "States.Runtime"
        ), f"ExecutionFailed events for {state}: {failed!r}"

    _delete_and_await(sfn, machine_arn, max(30.0, _time_left(ctx) - 60))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
