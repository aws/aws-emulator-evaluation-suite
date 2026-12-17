"""intrinsic-open-escape-backslash-in-literal-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-open-escape-backslash-in-literal-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

# The intrinsic text the Pass state evaluates: a lone backslash before 'b', and the same
# literal with the backslash itself escaped.
_LONE = "States.Format('dir\\bin {}', $.who)"
_PAIRED = "States.Format('dir\\\\bin {}', $.who)"


def _limit(ctx, ceiling: float) -> float:
    """How long a wait may run: within the runner's remaining time, at least 10 s."""
    left = ctx.time_left()
    return ceiling if left is None else max(10.0, min(ceiling, left - 20.0))


def _exists(sfn, arn: str) -> bool:
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return False
        raise
    return True


def _drop_machine(ctx, sfn, arn: str) -> None:
    """DeleteStateMachine, then poll until the machine no longer describes."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + _limit(ctx, 240.0)
    while _exists(sfn, arn):
        if time.monotonic() > deadline:
            raise AssertionError("escape machine still describes after DeleteStateMachine")
        time.sleep(2)


def _drop_role(iam, sfn, role: str, machines: list) -> None:
    """Delete the role only when none of the machines made with it remain."""
    left = [m for m in machines if _exists(sfn, m)]
    if left:
        raise AssertionError(f"role retained: {len(left)} machine(s) made with it still exist")
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _role(ctx, sfn, machines: list) -> str:
    """An execution role only Step Functions may assume; Pass states need no permissions."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-esc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, sfn, role, machines))
    return role_arn


def _definition(expr: str) -> str:
    return json.dumps({
        "StartAt": "Render",
        "States": {"Render": {"Type": "Pass", "Parameters": {"text.$": expr}, "End": True}},
    })


def _create(ctx, sfn, name: str, role_arn: str, expr: str, machines: list) -> str:
    """CreateStateMachine, backing off only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=_definition(expr), type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions cannot assume the role until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))
    machines.append(arn)
    ctx.on_cleanup(lambda a=arn: _drop_machine(ctx, sfn, a))
    return arn


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _listed(sfn, name: str) -> list:
    pages = sfn.get_paginator("list_state_machines").paginate()
    return [m["name"] for page in pages for m in page["stateMachines"] if m["name"] == name]


def _finish(ctx, sfn, arn: str, payload: dict) -> dict:
    """Start a run and describe it until its status is terminal."""
    run_arn = sfn.start_execution(stateMachineArn=arn, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + _limit(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"run with {payload!r} still RUNNING at its deadline")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A backslash that escapes nothing in an intrinsic string literal makes CreateStateMachine refuse
    the definition, while the escaped pair is accepted and renders as one literal backslash.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machines: list = []
    role_arn = _role(ctx, sfn, machines)
    name = ctx.unique_name("sim2real-sfn-esc-")

    def lone_create():
        # Should the lone escape be accepted, the machine is still registered for deletion.
        arn = _create(ctx, sfn, name, role_arn, _LONE, machines)
        return {"stateMachineArn": arn}

    got = _refusal(lone_create)
    want = ("InvalidDefinition", (
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: The value for the field "
        "'text.$' must be a valid JSONPath or a valid intrinsic function call at "
        "/States/Render/Parameters'"
    ))
    assert got == want, f"{_LONE}: expected {want!r}, got {got!r}"
    assert _listed(sfn, name) == [], "the refused definition left a machine under its name"

    arn = _create(ctx, sfn, name, role_arn, _PAIRED, machines)
    first = _finish(ctx, sfn, arn, {"who": "Ana"})
    assert first["status"] == "SUCCEEDED", (
        f"the escaped backslash must render, got {first['status']!r} "
        f"error={first.get('error')!r} cause={first.get('cause')!r}"
    )
    assert json.loads(first["output"]) == {"text": "dir\\bin Ana"}, (
        f"{_PAIRED} gave {first.get('output')!r}, expected one backslash before 'bin'"
    )
    second = _finish(ctx, sfn, arn, {"who": "Bo"})
    assert second["status"] == "SUCCEEDED", f"second run ended {second['status']!r}"
    assert json.loads(second["output"]) == {"text": "dir\\bin Bo"}, (
        f"{_PAIRED} with who='Bo' gave {second.get('output')!r}"
    )
    # The delete outlasts the teardown budget, so it is awaited while the role still exists.
    _drop_machine(ctx, sfn, arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
