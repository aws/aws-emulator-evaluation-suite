"""map-tolerated-failure-count-negative-rejected-on-create-and-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-tolerated-failure-count-negative-rejected-on-create-and-update"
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

_REFUSAL = (
    "InvalidDefinition",
    "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Minimum value is 0 at "
    "/States/Sort/ToleratedFailureCount'",
)


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _fan_out(tolerated: int) -> dict:
    """A Distributed Map over the input's parcels that tolerates ``tolerated`` failed items."""
    return {
        "StartAt": "Sort",
        "States": {"Sort": {
            "Type": "Map",
            "ItemsPath": "$.parcels",
            "ToleratedFailureCount": tolerated,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                "StartAt": "Weigh",
                "States": {"Weigh": {"Type": "Pass", "End": True}},
            },
            "End": True,
        }},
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
    name = ctx.unique_name("sim2real-sfn-tfc-")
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


def _machine_arn(ctx, name: str) -> str:
    return f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{name}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Distributed Map ToleratedFailureCount of -1 is refused by CreateStateMachine and by
    UpdateStateMachine, leaving nothing created and the stored 0 unchanged; 0 is accepted.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-distributed.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _make_role(ctx)

    kept_name = ctx.unique_name("sim2real-sfn-tfc-")
    kept_arn = _create(ctx, sfn, kept_name, role_arn, _fan_out(0))
    stored = json.loads(sfn.describe_state_machine(stateMachineArn=kept_arn)["definition"])
    assert stored == _fan_out(0), f"a ToleratedFailureCount of 0 must be stored as sent, got {stored!r}"

    refused_name = ctx.unique_name("sim2real-sfn-tfc-")
    ctx.on_cleanup(_teardown(
        lambda: _drop_machine(ctx, sfn, _machine_arn(ctx, refused_name)), "StateMachineDoesNotExist",
    ))
    got = _refusal(lambda: sfn.create_state_machine(
        name=refused_name, roleArn=role_arn, definition=json.dumps(_fan_out(-1)),
        type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
    ))
    assert got == _REFUSAL, f"CreateStateMachine with ToleratedFailureCount -1: expected {_REFUSAL!r}, got {got!r}"
    refused_arn = _machine_arn(ctx, refused_name)
    absent = _refusal(lambda: sfn.describe_state_machine(stateMachineArn=refused_arn))
    assert absent == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{refused_arn}'"), (
        f"a refused create must leave no state machine behind, DescribeStateMachine gave {absent!r}"
    )

    got = _refusal(lambda: sfn.update_state_machine(
        stateMachineArn=kept_arn, definition=json.dumps(_fan_out(-1)),
    ))
    assert got == _REFUSAL, f"UpdateStateMachine with ToleratedFailureCount -1: expected {_REFUSAL!r}, got {got!r}"
    after = json.loads(sfn.describe_state_machine(stateMachineArn=kept_arn)["definition"])
    assert after == _fan_out(0), f"a refused update must keep the stored definition, got {after!r}"

    sfn.update_state_machine(stateMachineArn=kept_arn, definition=json.dumps(_fan_out(1)))
    updated = json.loads(sfn.describe_state_machine(stateMachineArn=kept_arn)["definition"])
    assert updated == _fan_out(1), f"an update to ToleratedFailureCount 1 must be stored, got {updated!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
