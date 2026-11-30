"""create-state-machine-name-longer-than-80-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-state-machine-name-longer-than-80-characters-rejected"
GROUP = "state_machine_lifecycle"
SERVICES = ["stepfunctions"]

_MAX = 80
_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_DOUBLER = json.dumps({
    "StartAt": "Double",
    "States": {"Double": {"Type": "Pass", "Parameters": {"twice.$": "States.MathAdd($.n, $.n)"},
                          "End": True}},
})
# Refused names are fixed rather than unique: nothing is created under them.
_TOO_LONG = "sim2real-sm-" + "w" * (_MAX + 1 - len("sim2real-sm-"))


def _swallow(undo, *gone: str):
    """Run ``undo``; only the codes in ``gone`` mean the resource is already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refused_create(ctx, client, name: str, role_arn: str) -> tuple[str, str]:
    """The (code, message) CreateStateMachine is refused with; an accepted create is torn down and raises."""
    try:
        made = client.create_state_machine(
            name=name, definition=_DOUBLER, roleArn=role_arn,
            tags=[{"key": "sim2real", "value": CHECK}],
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda a=made["stateMachineArn"]: _machine_gone(ctx.client("stepfunctions"), a))
    raise AssertionError(f"a {len(name)}-character name was accepted instead of refused")


def _machine_gone(sfn, arn: str) -> None:
    """Delete the machine and wait until it is deleting with no running execution left to use the
    role, so the role is removed only once nothing can assume it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for attempt in range(8):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
            if not running:
                return
        time.sleep(min(2 ** attempt, 5))
    raise AssertionError("state machine neither deleting nor gone, or still running, after its delete")


def _create(ctx, sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, retried with backoff only while a new role is not yet assumable."""
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=_DOUBLER, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 ** attempt)
            continue
        ctx.on_cleanup(lambda a=arn: _machine_gone(sfn, a))
        return arn
    raise AssertionError("unreachable")


def _listed_names(sfn) -> set[str]:
    return {m["name"] for page in sfn.get_paginator("list_state_machines").paginate()
            for m in page["stateMachines"]}


def _length_refusal(value_part: str, bound: str, limit: int) -> tuple[str, str]:
    return (
        "ValidationException",
        f"1 validation error detected: Value {value_part}at 'name' failed to satisfy constraint: "
        f"Member must have length {bound} {limit}",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStateMachine accepts an 80-character name, stores it verbatim and runs the machine;
    an 81-character or empty name is refused and leaves no machine behind."""
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-name-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME, Description=f"sim2real {CHECK}",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    stem = ctx.unique_name("sim2real-sm-")
    at_limit = stem + "n" * (_MAX - len(stem))
    arn = _create(ctx, sfn, at_limit, role_arn)
    assert arn.endswith(f":{ctx.account}:stateMachine:{at_limit}"), (
        f"the ARN should end with the account and the {_MAX}-character name, got one of {len(arn)} chars"
    )
    described = sfn.describe_state_machine(stateMachineArn=arn)
    assert described["name"] == at_limit, f"stored name is {len(described['name'])} chars, not {_MAX}"

    started = sfn.start_execution(stateMachineArn=arn, input=json.dumps({"n": 21}))
    for attempt in range(20):
        execution = sfn.describe_execution(executionArn=started["executionArn"])
        if execution["status"] != "RUNNING":
            break
        time.sleep(min(2 ** attempt, 5))
    assert execution["status"] == "SUCCEEDED", f"execution ended {execution['status']!r}: {execution.get('cause')!r}"
    assert json.loads(execution["output"]) == {"twice": 42}, f"execution output was {execution.get('output')!r}"

    got = _refused_create(ctx, sfn, _TOO_LONG, role_arn)
    expected = _length_refusal(f"'{_TOO_LONG}' ", "less than or equal to", _MAX)
    assert got == expected, f"an {len(_TOO_LONG)}-character name: expected {expected!r}, got {got!r}"

    # The SDK refuses an empty name before sending; the service's own minimum is what is graded.
    unchecked = ctx.client("stepfunctions", config=Config(parameter_validation=False))
    got = _refused_create(ctx, unchecked, "", role_arn)
    expected = _length_refusal("'' ", "greater than or equal to", 1)
    assert got == expected, f"an empty name: expected {expected!r}, got {got!r}"

    names = _listed_names(sfn)
    assert at_limit in names, f"the {_MAX}-character machine is missing from ListStateMachines"
    assert _TOO_LONG not in names, "the refused 81-character name was listed as a state machine"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
