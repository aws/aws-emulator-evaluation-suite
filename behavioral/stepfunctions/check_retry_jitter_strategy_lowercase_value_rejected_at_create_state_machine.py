"""retry-jitter-strategy-lowercase-value-rejected-at-create-state-machine."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-jitter-strategy-lowercase-value-rejected-at-create-state-machine"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _definition(jitter: str) -> str:
    """A Parallel state whose single retrier spreads its waits with JitterStrategy ``jitter``."""
    return json.dumps(
        {
            "StartAt": "Guarded",
            "States": {
                "Guarded": {
                    "Type": "Parallel",
                    "Branches": [{"StartAt": "Noop", "States": {"Noop": {"Type": "Pass", "End": True}}}],
                    "Retry": [{"ErrorEquals": ["Probe.Flaky"], "MaxAttempts": 2, "JitterStrategy": jitter}],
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
    raise AssertionError("CreateStateMachine accepted JitterStrategy 'full' and made a machine")


def _retire(ctx, sfn, *arns: str) -> None:
    """Delete state machines and poll, inside the check's remaining time, until describe says each is gone."""
    for arn in arns:
        sfn.delete_state_machine(stateMachineArn=arn)
    left = ctx.time_left()
    deadline = time.monotonic() + ((left - 60.0) if left else 600.0)
    for arn in arns:
        _gone(sfn, arn, deadline)


def _gone(sfn, arn: str, deadline: float) -> None:
    """Poll DescribeStateMachine until it answers not-found for ``arn``, raising at ``deadline``."""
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
    """JitterStrategy takes FULL or NONE exactly: both are stored as given, while the lowercase spelling
    'full' is refused with InvalidDefinition and no state machine is created for it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-jit-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda r=role: _delete_role_after(iam, sfn, r, machines))

    accepted = ctx.unique_name("sim2real-sfn-jit-ok-")
    ok_arn = _create(ctx, sfn, accepted, _definition("FULL"), role_arn, machines)
    desc = sfn.describe_state_machine(stateMachineArn=ok_arn)
    assert desc["status"] == "ACTIVE", f"the JitterStrategy FULL machine is {desc['status']!r}, not ACTIVE"
    stored = json.loads(desc["definition"])["States"]["Guarded"]["Retry"][0]["JitterStrategy"]
    assert stored == "FULL", f"the stored retrier holds JitterStrategy={stored!r}, expected 'FULL'"

    plain_arn = _create(ctx, sfn, ctx.unique_name("sim2real-sfn-jit-none-"), _definition("NONE"), role_arn, machines)
    desc = sfn.describe_state_machine(stateMachineArn=plain_arn)
    assert desc["status"] == "ACTIVE", f"the JitterStrategy NONE machine is {desc['status']!r}, not ACTIVE"
    stored = json.loads(desc["definition"])["States"]["Guarded"]["Retry"][0]["JitterStrategy"]
    assert stored == "NONE", f"the stored retrier holds JitterStrategy={stored!r}, expected 'NONE'"

    refused = ctx.unique_name("sim2real-sfn-jit-no-")
    got = _refusal(ctx, sfn, refused, _definition("full"), role_arn, machines)
    want = (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Value should be one of the "
        "following: [NONE, FULL] at /States/Guarded/Retry[0]/JitterStrategy'",
    )
    assert got == want, f"JitterStrategy 'full' was refused with {got!r}, expected {want!r}"

    refused_arn = ok_arn.rsplit(":", 1)[0] + ":" + refused
    try:
        sfn.describe_state_machine(stateMachineArn=refused_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    else:
        raise AssertionError("a state machine exists under the name whose definition was refused")

    _retire(ctx, sfn, ok_arn, plain_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
