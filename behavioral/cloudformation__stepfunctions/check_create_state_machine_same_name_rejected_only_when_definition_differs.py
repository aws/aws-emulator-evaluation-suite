"""create-state-machine-same-name-rejected-only-when-definition-differs."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "create-state-machine-same-name-rejected-only-when-definition-differs"
GROUP = "state-machine"
SERVICES = ["cloudformation", "stepfunctions"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStateMachine keys an existing name's idempotency on the definition alone: a
    different roleArn is silently ignored and the original role stands, but a different
    definition is rejected with StateMachineAlreadyExists, leaving the original untouched.
    """
    sfn = ctx.client("stepfunctions")
    role_a = _sfn_role(ctx)
    name = ctx.unique_name("sim2real-scn-sfn-")

    first = _create(ctx, name=name, role_arn=role_a, definition=_ASL_A)
    arn = first["stateMachineArn"]

    # positive control: byte-identical re-request is accepted and creates nothing new
    again = sfn.create_state_machine(name=name, definition=_ASL_A, roleArn=role_a, type="STANDARD")
    assert again["stateMachineArn"] == arn, (
        f"the identical re-create returned {again['stateMachineArn']!r}, not the original {arn!r} — "
        f"an idempotent create must resolve to the same resource"
    )
    assert again["creationDate"] == first["creationDate"], (
        f"the identical re-create reported creationDate {again['creationDate']!r} against the "
        f"original's {first['creationDate']!r} — it must be recognised, not re-created"
    )

    # a DIFFERENT roleArn, same name and definition, is not a conflict either: the idempotency
    # check does not compare roleArn, so the request's new role is silently ignored
    role_b = _sfn_role(ctx)
    reroled = sfn.create_state_machine(name=name, definition=_ASL_A, roleArn=role_b, type="STANDARD")
    assert reroled["stateMachineArn"] == arn, (
        f"a same-name, same-definition create with a different roleArn minted "
        f"{reroled['stateMachineArn']!r} instead of resolving to {arn!r}"
    )
    assert reroled["creationDate"] == first["creationDate"], (
        f"a same-name, same-definition create with a different roleArn reported a new "
        f"creationDate {reroled['creationDate']!r} against the original's {first['creationDate']!r}"
    )
    after_reroled = sfn.describe_state_machine(stateMachineArn=arn)
    assert after_reroled["roleArn"] == role_a, (
        f"the ignored roleArn from the idempotent re-create still took effect: live roleArn is "
        f"{after_reroled['roleArn']!r}, expected the original {role_a!r}"
    )
    assert "revisionId" not in after_reroled, (
        f"the idempotent re-create with a different roleArn left revisionId "
        f"{after_reroled.get('revisionId')!r} behind, so it was recorded as a revision"
    )

    # the claim: change ONLY the definition and the same name is now a conflict
    code, message = _error(
        lambda: sfn.create_state_machine(name=name, definition=_ASL_B, roleArn=role_a, type="STANDARD")
    )
    assert code == "StateMachineAlreadyExists", (
        f"creating {name!r} again with a DIFFERENT definition returned {code!r}, expected "
        f"StateMachineAlreadyExists"
    )
    expected_message = f"State Machine Already Exists: '{arn}'"
    assert message == expected_message, (
        f"expected the StateMachineAlreadyExists message {expected_message!r}, got {message!r}"
    )

    # the effect is absent: the rejected call did not replace the definition
    live = sfn.describe_state_machine(stateMachineArn=arn)
    assert live["definition"] == _ASL_A, (
        f"the rejected create still changed the definition to {live['definition']!r} — a refused "
        f"request must leave state untouched"
    )
    assert "revisionId" not in live, (
        f"the rejected create left revisionId {live.get('revisionId')!r} behind, so it was recorded "
        f"as a revision despite failing"
    )

    # and the name still resolves to exactly one machine
    names = _list_names(ctx)
    assert names.count(name) == 1, (
        f"{name!r} appears {names.count(name)} times in ListStateMachines — the conflict must not "
        f"have created a second entry"
    )

    # restore: once the name-holder is gone, the identical (name, DIFFERENT definition) call that
    # was just rejected succeeds, proving the conflict was scoped to the live resource and not a
    # permanently invalid definition
    sfn.delete_state_machine(stateMachineArn=arn)
    restored = _create(ctx, name=name, role_arn=role_a, definition=_ASL_B, retry_name_conflict=True)
    restored_arn = restored["stateMachineArn"]
    assert restored_arn == arn, (
        f"the restored create under the same name minted {restored_arn!r} instead of reusing "
        f"{arn!r} — a state machine's arn is derived from its name alone"
    )
    described = sfn.describe_state_machine(stateMachineArn=restored_arn)
    assert described["definition"] == _ASL_B, (
        f"post-restore create must take the NEW definition; expected {_ASL_B!r}, "
        f"got {described['definition']!r}"
    )


def _asl(comment: str) -> str:
    return json.dumps(
        {
            "Comment": comment,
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


_ASL_A = _asl("reconciliation task orchestration")
_ASL_B = _asl("reconciliation task orchestration, altered")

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
_NAME_RELEASE_WAIT_S = 180.0


def _teardown(undo, *not_found: str):
    """``undo()`` where a failed delete raises; only ``not_found`` codes mean it is gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS.

    A falsy sentinel on success would turn the strongest possible signal — the target accepted
    input real AWS rejects — into something that reads like a naming difference.
    """
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call SUCCEEDED; real AWS rejects it, got {result!r}")


def _list_names(ctx) -> list[str]:
    """PAGINATED. The account is shared, so page one is not the answer."""
    names: list[str] = []
    for page in ctx.client("stepfunctions").get_paginator("list_state_machines").paginate():
        names.extend(m["name"] for m in page["stateMachines"])
    return names


def _sfn_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-scn-sfnrole-")
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    return arn


def _create(ctx, *, name: str, role_arn: str, definition: str, sm_type: str = "STANDARD",
            retry_name_conflict: bool = False) -> dict:
    """CreateStateMachine with the bounded retry a fresh IAM role needs (no pollable condition),
    and, when ``retry_name_conflict``, the bounded retry a just-freed name needs while its prior
    holder finishes deleting."""
    from botocore.exceptions import ClientError

    sfn = ctx.client("stepfunctions")
    kwargs = {"name": name, "definition": definition, "roleArn": role_arn,
              "tags": [{"key": "sim2real:managed", "value": "true"}]}
    if sm_type != "STANDARD":
        kwargs["type"] = sm_type
    retry_codes = {"AccessDeniedException"}
    budget_s = _ROLE_PROPAGATION_WAIT_S
    if retry_name_conflict:
        retry_codes |= {"StateMachineDeleting", "StateMachineAlreadyExists"}
        budget_s = _NAME_RELEASE_WAIT_S
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            resp = sfn.create_state_machine(**kwargs)
            break
        except ClientError as exc:
            last = exc
            if exc.response["Error"]["Code"] not in retry_codes:
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"create_state_machine for {name!r} still failing after {budget_s}s: {last}"
                ) from exc
            time.sleep(3)
    arn = resp["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist"))
    return resp


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
