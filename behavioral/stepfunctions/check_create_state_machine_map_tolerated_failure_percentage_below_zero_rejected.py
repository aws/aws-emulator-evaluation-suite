"""create-state-machine-map-tolerated-failure-percentage-below-zero-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-state-machine-map-tolerated-failure-percentage-below-zero-rejected"
GROUP = "definition_validation"
SERVICES = ["stepfunctions"]

_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

_STATE = "Fan"
_MESSAGE = ("Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Minimum value is 0.0 at "
            f"/States/{_STATE}/ToleratedFailurePercentage'")


def _distributed(threshold) -> dict:
    """A Distributed Map over the execution input with the given tolerated failure percentage."""
    return {
        "StartAt": _STATE,
        "States": {_STATE: {
            "Type": "Map",
            "ItemsPath": "$.rows",
            "ToleratedFailurePercentage": threshold,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                "StartAt": "Keep",
                "States": {"Keep": {"Type": "Pass", "End": True}},
            },
            "End": True,
        }},
    }


def _unless_missing(undo, *missing: str):
    """A teardown that raises on any failure other than the listed not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _create(sfn, name: str, role_arn: str, definition: dict) -> str:
    """CreateStateMachine, retrying only while the fresh role is not yet assumable."""
    for attempt in range(1, 11):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 10:
                raise
            time.sleep(min(2.0 * attempt, 10.0))
    raise AssertionError("unreachable: the loop returns or raises")


def _names(sfn) -> set:
    pages = sfn.get_paginator("list_state_machines").paginate()
    return {sm["name"] for page in pages for sm in page["stateMachines"]}


def _listed_with(ctx, sfn, name: str) -> set:
    """ListStateMachines names, polled until ``name`` appears, bounded by the time left."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 20.0)))
    while True:
        names = _names(sfn)
        if name in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError("the accepted machine with threshold 0 never appeared in the listing")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStateMachine refuses a Distributed Map ToleratedFailurePercentage of -1 with
    InvalidDefinition and creates nothing, while the lower bound 0 is accepted and stored.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-distributed.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-tfp-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_POLICY, Description="sim2real map threshold role",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_unless_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    floor_name = ctx.unique_name("sim2real-tfp-zero-")
    floor_arn = _create(sfn, floor_name, role_arn, _distributed(0))
    want_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{floor_name}"
    assert floor_arn == want_arn, (
        f"CreateStateMachine returned an ARN of shape {re.sub(r'[0-9]{12}', '<account>', floor_arn)!r}, "
        f"expected arn:aws:states:{ctx.region}:<account>:stateMachine:{floor_name}"
    )
    ctx.on_cleanup(_unless_missing(lambda: sfn.delete_state_machine(stateMachineArn=floor_arn),
                                   "StateMachineDoesNotExist"))
    stored = json.loads(sfn.describe_state_machine(stateMachineArn=floor_arn)["definition"])
    assert stored["States"][_STATE]["ToleratedFailurePercentage"] == 0, (
        f"the stored threshold is {stored['States'][_STATE].get('ToleratedFailurePercentage')!r}, "
        "expected 0"
    )

    below_name = ctx.unique_name("sim2real-tfp-neg-")
    try:
        made = _create(sfn, below_name, role_arn, _distributed(-1))
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), err.get("Message"))
    else:
        ctx.on_cleanup(_unless_missing(lambda: sfn.delete_state_machine(stateMachineArn=made),
                                       "StateMachineDoesNotExist"))
        raise AssertionError("a threshold of -1 must be refused, but the machine was created")
    assert got == ("InvalidDefinition", _MESSAGE), (
        f"expected ('InvalidDefinition', {_MESSAGE!r}), got {got!r}"
    )

    listed = _listed_with(ctx, sfn, floor_name)
    assert below_name not in listed, "the refused machine must not appear in ListStateMachines"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
