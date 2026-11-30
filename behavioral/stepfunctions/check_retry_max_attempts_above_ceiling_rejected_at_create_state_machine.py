"""retry-max-attempts-above-ceiling-rejected-at-create-state-machine."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-max-attempts-above-ceiling-rejected-at-create-state-machine"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_CEILING = 99_999_999
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _definition(attempts: int) -> str:
    """A Parallel state with a never-retry retrier beside one allowing ``attempts`` retries."""
    return json.dumps(
        {
            "StartAt": "Guarded",
            "States": {
                "Guarded": {
                    "Type": "Parallel",
                    "Branches": [{"StartAt": "Noop", "States": {"Noop": {"Type": "Pass", "End": True}}}],
                    "Retry": [
                        {"ErrorEquals": ["Probe.Fatal"], "MaxAttempts": 0},
                        {"ErrorEquals": ["Probe.Flaky"], "MaxAttempts": attempts},
                    ],
                    "End": True,
                }
            },
        }
    )


def _undo(fn, *gone: str):
    """A cleanup that runs ``fn`` and raises on every error but the resource's own not-found."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _delete_role_after(iam, sfn, role: str, machines: list) -> None:
    """Delete ``role`` only once every machine made with it is gone; raise, keeping it, if one lingers."""
    deadline = time.monotonic() + 45.0
    for arn in machines:
        while True:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                    break
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"role {role} kept: a state machine it serves is still deleting")
            time.sleep(2)
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create(ctx, sfn, name: str, definition: str, role_arn: str, machines: list) -> str:
    """CreateStateMachine, waiting out only the AccessDeniedException of a role IAM has not propagated."""
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
            continue
        machines.append(arn)
        ctx.on_cleanup(_undo(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _refusal(ctx, sfn, name: str, definition: str, role_arn: str, machines: list) -> tuple[str, str]:
    """The (code, message) CreateStateMachine is refused with; an acceptance is cleaned up and raised."""
    try:
        arn = sfn.create_state_machine(
            name=name, definition=definition, roleArn=role_arn,
            tags=[{"key": "sim2real", "value": CHECK}],
        )["stateMachineArn"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    machines.append(arn)
    ctx.on_cleanup(_undo(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a), "StateMachineDoesNotExist"))
    raise AssertionError(f"CreateStateMachine accepted MaxAttempts={_CEILING + 1} and made a machine")


def _retire(ctx, sfn, arn: str) -> None:
    """Delete a state machine and poll, inside the check's remaining time, until describe says it is gone."""
    sfn.delete_state_machine(stateMachineArn=arn)
    left = ctx.time_left()
    deadline = time.monotonic() + ((left - 60.0) if left else 600.0)
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
            return
        if time.monotonic() > deadline:
            raise AssertionError("the deleted state machine was still described when the wait ran out")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A retrier's MaxAttempts is accepted at 0 and at its documented maximum of 99999999 and refused
    one above it with InvalidDefinition, and no state machine is created for the refused definition.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-att-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda r=role: _delete_role_after(iam, sfn, r, machines))

    accepted = ctx.unique_name("sim2real-sfn-att-ok-")
    ok_arn = _create(ctx, sfn, accepted, _definition(_CEILING), role_arn, machines)
    desc = sfn.describe_state_machine(stateMachineArn=ok_arn)
    assert desc["status"] == "ACTIVE", f"the MaxAttempts={_CEILING} machine is {desc['status']!r}, not ACTIVE"
    stored = [r["MaxAttempts"] for r in json.loads(desc["definition"])["States"]["Guarded"]["Retry"]]
    assert stored == [0, _CEILING], f"the stored retriers hold MaxAttempts {stored!r}, expected [0, {_CEILING}]"

    refused = ctx.unique_name("sim2real-sfn-att-no-")
    got = _refusal(ctx, sfn, refused, _definition(_CEILING + 1), role_arn, machines)
    want = (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Maximum value is 99999999 at "
        "/States/Guarded/Retry[1]/MaxAttempts'",
    )
    assert got == want, f"MaxAttempts={_CEILING + 1} was refused with {got!r}, expected {want!r}"

    refused_arn = ok_arn.rsplit(":", 1)[0] + ":" + refused
    try:
        sfn.describe_state_machine(stateMachineArn=refused_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    else:
        raise AssertionError("a state machine exists under the name whose definition was refused")

    _retire(ctx, sfn, ok_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
