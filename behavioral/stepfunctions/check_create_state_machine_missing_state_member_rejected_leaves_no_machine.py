"""create-state-machine-missing-state-member-rejected-leaves-no-machine."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-state-machine-missing-state-member-rejected-leaves-no-machine"
GROUP = "definition-validation"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}

_LEAF = {"StartAt": "Leaf", "States": {"Leaf": {"Type": "Pass", "End": True}}}

_TASK_RESOURCE = "arn:aws:states:::aws-sdk:sfn:listActivities"

# Per state type: the one-state definition missing the member its type requires, the message that
# names it at the state's path, and the twin with that member present. A Choice takes no End, so
# its twin routes to a Pass leaf.
_CASES = {
    "task": (
        {"StartAt": "Worker", "States": {"Worker": {"Type": "Task", "End": True}}},
        "SCHEMA_VALIDATION_FAILED: These fields are required: [Resource] at /States/Worker",
        {
            "StartAt": "Worker",
            "States": {
                "Worker": {"Type": "Task", "Resource": _TASK_RESOURCE, "Parameters": {}, "End": True}
            },
        },
    ),
    "choice": (
        {"StartAt": "Route", "States": {"Route": {"Type": "Choice", "End": True}}},
        "SCHEMA_VALIDATION_FAILED: These fields are required: [Choices] at /States/Route, "
        "SCHEMA_VALIDATION_FAILED: Field 'End' is not supported at /States/Route",
        {
            "StartAt": "Route",
            "States": {
                "Route": {
                    "Type": "Choice",
                    "Choices": [{"Variable": "$.go", "IsPresent": True, "Next": "Leaf"}],
                    "Default": "Leaf",
                },
                "Leaf": {"Type": "Pass", "End": True},
            },
        },
    ),
    "map": (
        {"StartAt": "Fan", "States": {"Fan": {"Type": "Map", "End": True}}},
        "SCHEMA_VALIDATION_FAILED: This object should have only one of the following fields: "
        "[ItemProcessor, Iterator] at /States/Fan",
        {
            "StartAt": "Fan",
            "States": {
                "Fan": {
                    "Type": "Map",
                    "ItemProcessor": {"ProcessorConfig": {"Mode": "INLINE"}, **_LEAF},
                    "End": True,
                }
            },
        },
    ),
    "parallel": (
        {"StartAt": "Split", "States": {"Split": {"Type": "Parallel", "End": True}}},
        "SCHEMA_VALIDATION_FAILED: These fields are required: [Branches] at /States/Split",
        {
            "StartAt": "Split",
            "States": {"Split": {"Type": "Parallel", "Branches": [_LEAF], "End": True}},
        },
    ),
}

_SM_ARN = r"^arn:aws[a-z-]*:states:{region}:{account}:stateMachine:{name}$"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_machines(sfn, arns: list[str], budget_s: float) -> None:
    """Delete every machine, then wait until each reads as gone, so the role is deleted only after."""
    for arn in arns:
        sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    pending = list(arns)
    while pending:
        try:
            sfn.describe_state_machine(stateMachineArn=pending[0])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
            pending.pop(0)
            continue
        if time.monotonic() > deadline:
            raise AssertionError(f"state machines {pending!r} still present {budget_s:.0f}s after delete")
        time.sleep(2)


def _names_with_prefix(sfn, prefix: str) -> set[str]:
    names = set()
    for page in sfn.get_paginator("list_state_machines").paginate():
        names.update(m["name"] for m in page["stateMachines"] if m["name"].startswith(prefix))
    return names


def _create_with_retry(sfn, ctx, **kwargs) -> dict:
    """CreateStateMachine, retrying only while a new role is not yet assumable (IAM propagation)."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            if (ctx.time_left() or 900.0) < 60:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateStateMachine refuses a one-state Task, Choice, Map or Parallel missing its required
    member with InvalidDefinition and an exact per-case message, and no machine of that name exists
    afterwards; for each type the twin with that member present is created, listed and stored.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    prefix = ctx.unique_name("sim2real-behav-sfnreq-")
    role_name = f"{prefix}-role"[:64]

    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_arn = role["Role"]["Arn"]
    assert re.match(rf"^arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}$", role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    )

    controls: dict[str, str] = {}
    ctx.on_cleanup(
        _teardown(
            lambda: _delete_machines(sfn, list(controls.values()), 45.0),
            "StateMachineDoesNotExist",
        )
    )

    refused_names = []
    for case, (definition, detail, valid) in _CASES.items():
        control_name = f"{prefix}-{case}-ok"
        created = _create_with_retry(
            sfn, ctx, name=control_name, definition=json.dumps(valid), roleArn=role_arn,
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        control_arn = created["stateMachineArn"]
        controls[control_name] = control_arn
        pattern = _SM_ARN.format(region=ctx.region, account=ctx.account, name=re.escape(control_name))
        assert re.match(pattern, control_arn), f"{case}: CreateStateMachine returned {control_arn!r}"

        name = f"{prefix}-{case}"
        refused_names.append(name)
        got = _refusal(
            lambda n=name, d=definition: sfn.create_state_machine(
                name=n, definition=json.dumps(d), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        )
        expected = ("InvalidDefinition", f"Invalid State Machine Definition: '{detail}'")
        assert got == expected, f"{case}: CreateStateMachine refused with {got!r}, expected {expected!r}"

    deadline = time.monotonic() + max(10.0, min(90.0, (ctx.time_left() or 900.0) - 60))
    while True:
        listed = _names_with_prefix(sfn, prefix)
        if set(controls) <= listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == set(controls), (
        f"ListStateMachines under the check's prefix shows {sorted(listed)!r}; expected only the "
        f"controls {sorted(controls)!r} and none of the refused {refused_names!r}"
    )

    arn_prefix = next(iter(controls.values())).rsplit(":", 1)[0]
    for name in refused_names:
        arn = f"{arn_prefix}:{name}"
        code, message = _refusal(lambda a=arn: sfn.describe_state_machine(stateMachineArn=a))
        assert code == "StateMachineDoesNotExist", f"DescribeStateMachine of refused {name!r} gave {code!r}"
        assert re.match(
            r"^State Machine Does Not Exist: 'arn:aws[a-z-]*:states:[a-z0-9-]+:[0-9]{12}:stateMachine:[^']+'$",
            message,
        ), f"DescribeStateMachine of refused {name!r} gave message {message!r}"

    for case, (_definition, _detail, valid) in _CASES.items():
        arn = controls[f"{prefix}-{case}-ok"]
        stored = json.loads(sfn.describe_state_machine(stateMachineArn=arn)["definition"])
        assert stored == valid, f"{case}: the control machine stored {stored!r}, expected {valid!r}"

    _delete_machines(sfn, list(controls.values()), max(60.0, (ctx.time_left() or 900.0) - 50))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
