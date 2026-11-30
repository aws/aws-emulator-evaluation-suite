"""state-machine-recreated-with-same-name-reuses-arn."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "state-machine-recreated-with-same-name-reuses-arn"
GROUP = "environment-fidelity"
SERVICES = ["cloudformation", "stepfunctions"]

@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a state machine and recreating it under the same name yields a byte-identical ARN,
    twice in a row, with a later creationDate each time and the new definition live.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _sfn_role(ctx)
    name = ctx.unique_name("sim2real-scn-sfn-")

    first = _create(ctx, name=name, role_arn=role_arn, definition=_ASL)
    arn = first["stateMachineArn"]
    assert arn.endswith(f":stateMachine:{name}"), (
        f"the create returned {arn!r}, which does not end in ':stateMachine:{name}' — the ARN is "
        f"supposed to be derived from the name"
    )
    created_at = [first["creationDate"]]
    seen = [arn]

    for cycle in (1, 2):
        _delete_and_wait(ctx, arn, cycle=cycle)
        again = _recreate(ctx, name=name, role_arn=role_arn, definition=_ASL, cycle=cycle)
        seen.append(again["stateMachineArn"])
        created_at.append(again["creationDate"])

    assert seen == [arn, arn, arn], (
        f"the three creates of name {name!r} returned {seen!r} — every one must be the same ARN, "
        f"because the ARN is derived from the name and not minted per create"
    )
    assert created_at[1] > created_at[0], (
        f"the recreated machine reports creationDate {created_at[1]!r}, which is not later than the "
        f"original's {created_at[0]!r} — the ARN is reused, the resource is not"
    )
    assert created_at[2] > created_at[1], (
        f"the second recreate reports creationDate {created_at[2]!r}, not later than the first "
        f"recreate's {created_at[1]!r}"
    )

    live = sfn.describe_state_machine(stateMachineArn=arn)
    assert live["status"] == "ACTIVE", (
        f"after two delete/recreate cycles the machine reports status {live['status']!r}, expected "
        f"ACTIVE — the reset must converge, not leave a transitional state"
    )
    assert live["definition"] == _ASL, (
        f"the reconverged machine serves {live['definition']!r}, not the definition it was recreated "
        f"from"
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
    """A cleanup running `undo()` where a failed delete raises.

    Only the resource's own not-found codes mean it is already gone.
    """
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _absent(ctx, arn: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        ctx.client("stepfunctions").describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"] == "StateMachineDoesNotExist"
    return False


def _delete_and_wait(ctx, arn: str, *, cycle: int) -> None:
    """Delete, then poll until describe reports it gone. DeleteStateMachine is asynchronous."""
    ctx.client("stepfunctions").delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 240.0
    while time.monotonic() < deadline:
        if _absent(ctx, arn):
            return
        time.sleep(3)
    raise AssertionError(f"cycle {cycle}: {arn} still describes 240s after DeleteStateMachine")


def _recreate(ctx, *, name: str, role_arn: str, definition: str, cycle: int) -> dict:
    """Create under a name whose delete may still be settling.

    StateMachineDeleting is the documented answer while the previous incarnation drains, so the retry
    is bounded rather than a bare sleep — and it is a retry on the SERVICE's transitional state, not
    on IAM propagation, which the role has long since finished.
    """
    from botocore.exceptions import ClientError

    sfn = ctx.client("stepfunctions")
    deadline = time.monotonic() + 240.0
    last = None
    while True:
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD"
            )
        except ClientError as exc:
            last = exc
            if exc.response["Error"]["Code"] != "StateMachineDeleting":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"cycle {cycle}: recreate still StateMachineDeleting after 240s: {last}"
                ) from exc
            time.sleep(3)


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
    # DeleteStateMachine is idempotent and never errors for an absent ARN, so no not-found code is
    # expected here; anything it does raise is a real cleanup failure.
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn)))
    return resp


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
