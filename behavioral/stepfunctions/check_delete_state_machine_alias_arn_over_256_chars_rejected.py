"""delete-state-machine-alias-arn-over-256-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-state-machine-alias-arn-over-256-chars-rejected"
GROUP = "alias-arn-length"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_DEFINITION = {"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _gone(read) -> tuple[str, str]:
    """Poll ``read`` until it is refused, since a deleted alias may stay readable briefly."""
    deadline = time.monotonic() + 60
    while True:
        try:
            read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError("the deleted alias was still readable 60 s after its delete")
        time.sleep(2)


def _make_role(iam, name: str) -> str:
    return iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """Create the state machine, retrying while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_DEFINITION),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            # IAM propagation of the role just created exposes no condition to poll.
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _delete_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until AWS has accepted the delete."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        time.sleep(2)
    raise AssertionError("state machine never reached DELETING after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteStateMachineAlias refuses an alias ARN longer than 256 characters as a length
    violation, leaves the alias in place, and still deletes it by its real ARN.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sfn-alias-role-")
    machine_name = ctx.unique_name("sim2real-sfn-alias-sm-")
    alias_name = "live"

    role_arn = _make_role(iam, role_name)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    machine_arn = _create_machine(sfn, machine_name, role_arn)
    ctx.on_cleanup(lambda arn=machine_arn: _delete_machine(sfn, arn))

    version_arn = sfn.publish_state_machine_version(stateMachineArn=machine_arn)["stateMachineVersionArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: sfn.delete_state_machine_version(stateMachineVersionArn=version_arn),
            "ResourceNotFound",
        )
    )
    alias_arn = sfn.create_state_machine_alias(
        name=alias_name,
        routingConfiguration=[{"stateMachineVersionArn": version_arn, "weight": 100}],
    )["stateMachineAliasArn"]
    ctx.on_cleanup(
        _teardown(lambda: sfn.delete_state_machine_alias(stateMachineAliasArn=alias_arn), "ResourceNotFound")
    )
    assert alias_arn == f"{machine_arn}:{alias_name}", (
        f"alias ARN does not extend the state machine ARN with ':{alias_name}': length {len(alias_arn)}"
    )

    too_long = alias_arn + "x" * (257 - len(alias_arn))
    got = _refusal(lambda: sfn.delete_state_machine_alias(stateMachineAliasArn=too_long))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'stateMachineAliasArn' failed to satisfy "
        "constraint: Member must have length less than or equal to 256",
    )
    assert got == expected, f"a 257-character alias ARN gave {got!r}, expected {expected!r}"

    described = sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)
    routes = [(r["stateMachineVersionArn"] == version_arn, r["weight"]) for r in described["routingConfiguration"]]
    assert described["name"] == alias_name and routes == [(True, 100)], (
        f"after the refused deletes the alias reads name={described['name']!r} routes={routes!r}"
    )

    sfn.delete_state_machine_alias(stateMachineAliasArn=alias_arn)
    got = _gone(lambda: sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn))
    expected = ("ResourceNotFound", f"Resource not found: '{alias_arn}'")
    assert got == expected, f"reading the alias after its delete gave {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
