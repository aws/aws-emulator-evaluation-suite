"""intrinsic-states-array-object-literal-argument-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-states-array-object-literal-argument-rejected"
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


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _wrapper(expr: str) -> str:
    return json.dumps(
        {
            "StartAt": "Gather",
            "States": {"Gather": {"Type": "Pass", "Parameters": {"bag.$": expr}, "End": True}},
        }
    )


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


def _create(sfn, name: str, definition: str, role_arn: str) -> str:
    """Create a state machine, retrying only while the fresh role is not assumable."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=definition,
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _listed(sfn, name: str) -> list:
    pages = sfn.get_paginator("list_state_machines").paginate()
    return [m["name"] for page in pages for m in page["stateMachines"] if m["name"] == name]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """States.Array takes JSON values only from paths or scalar literals: an object literal argument
    is refused at create as an invalid definition, while the same object read from a path runs.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-gather-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(
        _teardown(lambda: _delete_role_after(iam, sfn, role_name, machines), "NoSuchEntity")
    )

    good_name = ctx.unique_name("sim2real-gather-ok-")
    good_arn = _create(
        sfn, good_name, _wrapper("States.Array($.crate, $.nothing, 'twine', 3)"), role_arn
    )
    ctx.on_cleanup(
        _teardown(
            lambda: sfn.delete_state_machine(stateMachineArn=good_arn), "StateMachineDoesNotExist"
        )
    )
    machines.append(good_arn)

    bad_name = ctx.unique_name("sim2real-gather-bad-")
    bad_arn = good_arn.replace(f":stateMachine:{good_name}", f":stateMachine:{bad_name}")
    assert bad_arn != good_arn, "could not derive the refused machine's ARN from the created one"

    def bad_create():
        created = sfn.create_state_machine(
            name=bad_name,
            definition=_wrapper("States.Array({}, 'twine')"),
            roleArn=role_arn,
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        ctx.on_cleanup(
            _teardown(
                lambda a=created["stateMachineArn"]: sfn.delete_state_machine(stateMachineArn=a),
                "StateMachineDoesNotExist",
            )
        )
        machines.append(created["stateMachineArn"])
        return created

    refused = _refusal(bad_create)
    expected = (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: The value for the field "
        "'bag.$' must be a valid JSONPath or a valid intrinsic function call at "
        "/States/Gather/Parameters'",
    )
    assert refused == expected, f"expected {expected!r}, got {refused!r}"

    missing = _refusal(lambda: sfn.describe_state_machine(stateMachineArn=bad_arn))
    assert missing == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{bad_arn}'"), (
        f"describing the refused machine gave {missing!r}"
    )
    assert _listed(sfn, bad_name) == [], "the refused state machine name appears in the listing"
    assert _listed(sfn, good_name) == [good_name], "the accepted neighbour is missing from the list"

    crate = {"lid": True, "slats": [1, 2]}
    execution_arn = sfn.start_execution(
        stateMachineArn=good_arn, input=json.dumps({"crate": crate, "nothing": None})
    )["executionArn"]
    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)
    assert desc["status"] == "SUCCEEDED", (
        f"neighbour execution ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    bag = json.loads(desc["output"])
    assert bag == {"bag": [crate, None, "twine", 3]}, (
        f"States.Array over a path object, null, string and number gave {bag!r}"
    )

    _delete_and_await(sfn, good_arn, max(30.0, _time_left(ctx) - 60))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
