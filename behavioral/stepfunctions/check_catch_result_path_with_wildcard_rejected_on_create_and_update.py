"""catch-result-path-with-wildcard-rejected-on-create-and-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "catch-result-path-with-wildcard-rejected-on-create-and-update"
GROUP = "definition_validation"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_WILDCARD = "$.faults[*]"
_REFUSAL = (
    "InvalidDefinition",
    "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Value is not a Reference Path: "
    "'[' must be followed by ' or '[' at /States/Guard/Catch[0]/ResultPath'",
)


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _guarded(result_path) -> dict:
    """A Parallel state whose Catch writes the error at ``result_path``."""
    return {
        "StartAt": "Guard",
        "States": {
            "Guard": {
                "Type": "Parallel",
                "Branches": [{"StartAt": "Ok", "States": {"Ok": {"Type": "Pass", "End": True}}}],
                "Catch": [{"ErrorEquals": ["States.ALL"], "ResultPath": result_path, "Next": "Recover"}],
                "End": True,
            },
            "Recover": {"Type": "Pass", "End": True},
        },
    }


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a success raises, naming what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-catchrp-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Description=f"sim2real {CHECK}", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and wait until it is gone or DELETING, so its role outlives its use."""
    sfn.delete_state_machine(stateMachineArn=arn)
    end = time.monotonic() + max(55.0, min(300.0, _time_left(ctx) - 20.0))
    while True:
        try:
            # Every execution has ended by now, so a DELETING machine no longer uses its role.
            if sfn.describe_state_machine(stateMachineArn=arn).get("status") == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("the state machine was still ACTIVE after its delete")
        time.sleep(2)


def _create(ctx, sfn, name: str, role_arn: str, definition: dict) -> str:
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition),
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by the service yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda a=arn: _drop_machine(ctx, sfn, a))
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Catch ResultPath holding a wildcard is not a reference path: CreateStateMachine and
    UpdateStateMachine refuse it and store nothing, while ResultPath null beside it is accepted.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-resultpath.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _make_role(ctx)

    kept_arn = _create(ctx, sfn, ctx.unique_name("sim2real-sfn-catchrp-"), role_arn, _guarded(None))
    stored = json.loads(sfn.describe_state_machine(stateMachineArn=kept_arn)["definition"])
    assert stored == _guarded(None), f"a Catch ResultPath null must be stored as sent, got {stored!r}"

    refused_name = ctx.unique_name("sim2real-sfn-catchrp-")
    refused_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{refused_name}"
    ctx.on_cleanup(_teardown(lambda: _drop_machine(ctx, sfn, refused_arn), "StateMachineDoesNotExist"))
    got = _refusal(lambda: sfn.create_state_machine(
        name=refused_name, roleArn=role_arn, definition=json.dumps(_guarded(_WILDCARD)),
        type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
    ))
    assert got == _REFUSAL, f"CreateStateMachine with Catch ResultPath {_WILDCARD!r}: expected {_REFUSAL!r}, got {got!r}"
    absent = _refusal(lambda: sfn.describe_state_machine(stateMachineArn=refused_arn))
    assert absent == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{refused_arn}'"), (
        f"a refused create must leave no state machine behind, DescribeStateMachine gave {absent!r}"
    )

    got = _refusal(lambda: sfn.update_state_machine(
        stateMachineArn=kept_arn, definition=json.dumps(_guarded(_WILDCARD)),
    ))
    assert got == _REFUSAL, f"UpdateStateMachine with Catch ResultPath {_WILDCARD!r}: expected {_REFUSAL!r}, got {got!r}"
    after = json.loads(sfn.describe_state_machine(stateMachineArn=kept_arn)["definition"])
    assert after == _guarded(None), f"a refused update must keep the stored definition, got {after!r}"

    sfn.update_state_machine(stateMachineArn=kept_arn, definition=json.dumps(_guarded("$.fault")))
    updated = json.loads(sfn.describe_state_machine(stateMachineArn=kept_arn)["definition"])
    assert updated == _guarded("$.fault"), (
        f"an update to the reference path '$.fault' must be stored, got {updated!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
