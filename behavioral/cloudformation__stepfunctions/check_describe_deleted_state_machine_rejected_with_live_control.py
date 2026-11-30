"""describe-deleted-state-machine-rejected-with-live-control."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "describe-deleted-state-machine-rejected-with-live-control"
GROUP = "environment-fidelity"
SERVICES = ["cloudformation", "stepfunctions"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After DeleteStateMachine converges, DescribeStateMachine, StartExecution and ListStateMachines
    all agree the ARN is gone, while a sibling machine made from the same role at the same time keeps
    answering — the delete is scoped to the one machine, not to the role or the credentials.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _sfn_role(ctx)

    doomed_name = ctx.unique_name("sim2real-scn-sfn-")
    doomed = _create(ctx, name=doomed_name, role_arn=role_arn, definition=_ASL)["stateMachineArn"]
    control_name = ctx.unique_name("sim2real-scn-sfnc-")
    control = _create(ctx, name=control_name, role_arn=role_arn, definition=_ASL)["stateMachineArn"]

    # both answer before the delete, so the refusal below is a change and not a starting condition
    assert sfn.describe_state_machine(stateMachineArn=doomed)["status"] == "ACTIVE", (
        f"{doomed!r} was not ACTIVE before the delete"
    )
    assert sfn.describe_state_machine(stateMachineArn=control)["status"] == "ACTIVE", (
        f"the control {control!r} was not ACTIVE before the delete"
    )

    sfn.delete_state_machine(stateMachineArn=doomed)
    code, message = _poll(
        lambda: _describe_code(ctx, doomed),
        lambda c: c[0] != _SUCCEEDED,
        description=f"{doomed} stops answering DescribeStateMachine",
    )
    expected_message = f"State Machine Does Not Exist: '{doomed}'"
    assert code == "StateMachineDoesNotExist", (
        f"the deleted machine's describe returned {code!r}, expected StateMachineDoesNotExist"
    )
    assert message == expected_message, (
        f"the deleted machine's describe message was {message!r}, expected {expected_message!r}"
    )

    # the same identity refuses through a SECOND operation, not just the one route
    start_code, start_message = _error_code(lambda: sfn.start_execution(stateMachineArn=doomed, input="{}"))
    assert start_code == "StateMachineDoesNotExist", (
        f"StartExecution against the deleted ARN returned {start_code!r}, expected "
        f"StateMachineDoesNotExist — one operation reporting absence and another not is worse than "
        f"either answer alone"
    )
    assert start_message == expected_message, (
        f"StartExecution against the deleted ARN returned message {start_message!r}, expected "
        f"{expected_message!r}"
    )

    # the effect is absent: the listing agrees
    names = _list_names(ctx)
    assert doomed_name not in names, (
        f"{doomed_name!r} is still in ListStateMachines after the delete converged"
    )

    # positive control: the sibling is untouched, so the refusal is about the deleted machine and not
    # about the role, the region or the credentials
    assert control_name in names, (
        f"the control {control_name!r} vanished from ListStateMachines too — the delete was not "
        f"scoped to one machine"
    )
    still = sfn.describe_state_machine(stateMachineArn=control)
    assert still["status"] == "ACTIVE", (
        f"the control reports status {still['status']!r} after its sibling was deleted"
    )
    assert still["definition"] == _ASL, (
        f"the control serves {still['definition']!r} after its sibling was deleted"
    )


_ASL = json.dumps(
    {
        "Comment": "reconciliation task orchestration",
        "StartAt": "Normalize",
        "States": {
            "Normalize": {
                "Type": "Pass",
                "Parameters": {"taskId.$": "$.taskId", "status": "NORMALIZED"},
                "ResultPath": "$.detail",
                "Next": "TaskSucceeded",
            },
            "TaskSucceeded": {"Type": "Succeed"},
        },
    }
)


_SUCCEEDED = "<succeeded>"


def _describe_code(ctx, arn: str):
    """The (code, message) DescribeStateMachine raises for *arn*, or (_SUCCEEDED, None) while it
    answers."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("stepfunctions").describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    return _SUCCEEDED, None


def _poll(probe, predicate, *, timeout_s=180.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _list_names(ctx) -> list[str]:
    """PAGINATED. The account is shared, so page one is not the answer."""
    names: list[str] = []
    for page in ctx.client("stepfunctions").get_paginator("list_state_machines").paginate():
        names.extend(m["name"] for m in page["stateMachines"])
    return names

def _error_code(fn):
    """The (code, message) fn() raises. Raises when the call SUCCEEDS, which is the strongest
    possible signal — the target accepted input real AWS rejects — and must not read like a code
    mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")

_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)

_ROLE_PROPAGATION_WAIT_S = 90.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only the resource's own
    ``not_found`` codes mean it is already gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sfn_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-scn-sfnrole-")
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    return arn


def _create(ctx, *, name: str, role_arn: str, definition: str, sm_type: str = "STANDARD") -> dict:
    """CreateStateMachine with the bounded retry a fresh IAM role needs (no pollable condition)."""
    from botocore.exceptions import ClientError

    sfn = ctx.client("stepfunctions")
    kwargs = {"name": name, "definition": definition, "roleArn": role_arn,
              "tags": [{"key": "sim2real:managed", "value": "true"}]}
    if sm_type != "STANDARD":
        kwargs["type"] = sm_type
    deadline = time.monotonic() + _ROLE_PROPAGATION_WAIT_S
    last = None
    while True:
        try:
            resp = sfn.create_state_machine(**kwargs)
            break
        except ClientError as exc:
            last = exc
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"CreateStateMachine still AccessDenied after {_ROLE_PROPAGATION_WAIT_S}s of "
                    f"role propagation: {last}"
                ) from exc
            time.sleep(3)
    arn = resp["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                              "StateMachineDoesNotExist"))
    return resp


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
