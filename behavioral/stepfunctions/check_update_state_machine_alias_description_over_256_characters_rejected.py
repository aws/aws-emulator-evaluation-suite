"""update-state-machine-alias-description-over-256-characters-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-state-machine-alias-description-over-256-characters-rejected"
GROUP = "aliases"
SERVICES = ["stepfunctions"]

_DESCRIPTION_MAX = 256
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _machine_deleting(sfn, arn: str) -> None:
    """Delete the state machine and wait until it is DELETING or gone, so no run can start."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 30
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine was still {status!r} 30 s after its delete")
        time.sleep(2)


def _create_machine(sfn, **request) -> dict:
    """CreateStateMachine, retried while the service cannot yet assume a role made moments ago."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _settled(sfn, arn: str) -> dict:
    deadline = time.monotonic() + 90
    while True:
        described = sfn.describe_execution(executionArn=arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError("a Pass-only execution was still RUNNING after 90 s")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateStateMachineAlias takes a 256-character description and refuses a 257-character one,
    leaving the alias's description and routing as they were and the alias still runnable.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-aliasupd-role-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    nonce = uuid.uuid4().hex
    definition = json.dumps({
        "StartAt": "Mark",
        "States": {"Mark": {"Type": "Pass", "Result": {"mark": nonce}, "End": True}},
    })
    created = _create_machine(sfn, name=ctx.unique_name("sim2real-aliasupd-sm-"),
                              definition=definition, roleArn=role_arn, publish=True,
                              tags=[{"key": "sim2real", "value": CHECK}])
    machine_arn = created["stateMachineArn"]
    ctx.on_cleanup(lambda: _machine_deleting(sfn, machine_arn))
    version_arn = created["stateMachineVersionArn"]

    alias_arn = sfn.create_state_machine_alias(
        name=f"live-{nonce[:12]}", description="first",
        routingConfiguration=[{"stateMachineVersionArn": version_arn, "weight": 100}],
    )["stateMachineAliasArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine_alias(stateMachineAliasArn=alias_arn),
                             "ResourceNotFound"))

    at_limit = f"route {nonce} ".ljust(_DESCRIPTION_MAX, "d")
    too_long = f"route {nonce} ".ljust(_DESCRIPTION_MAX + 1, "e")

    sfn.update_state_machine_alias(stateMachineAliasArn=alias_arn, description=at_limit)
    described = sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)
    assert described.get("description") == at_limit, (
        f"after the update the alias reports a description of length "
        f"{len(described.get('description') or '')}, expected {_DESCRIPTION_MAX}"
    )

    code, message = _refusal(lambda: sfn.update_state_machine_alias(
        stateMachineAliasArn=alias_arn, description=too_long))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'description' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_DESCRIPTION_MAX}",
    ), f"a 257-character alias description was refused with {code!r} / {message!r}"

    after = sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)
    assert after.get("description") == at_limit, (
        f"the refused update changed the description to one of length "
        f"{len(after.get('description') or '')}"
    )
    routes = [(r["stateMachineVersionArn"], r["weight"]) for r in after["routingConfiguration"]]
    assert routes == [(version_arn, 100)], (
        f"the refused update changed the routing to {len(routes)} route(s) with weights "
        f"{[w for _, w in routes]!r}"
    )

    execution_arn = sfn.start_execution(stateMachineArn=alias_arn,
                                        input=json.dumps({}))["executionArn"]
    final = _settled(sfn, execution_arn)
    assert final["status"] == "SUCCEEDED", f"the run through the alias ended {final['status']!r}"
    assert final.get("stateMachineAliasArn") == alias_arn, (
        "the run started through the alias does not report that alias"
    )
    assert final.get("stateMachineVersionArn") == version_arn, (
        "the run started through the alias does not report the version it routes to"
    )
    assert json.loads(final["output"]) == {"mark": nonce}, (
        f"the run through the alias produced {final.get('output')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
