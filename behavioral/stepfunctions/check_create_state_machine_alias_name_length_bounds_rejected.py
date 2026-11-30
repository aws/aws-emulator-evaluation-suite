"""create-state-machine-alias-name-length-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-state-machine-alias-name-length-bounds-rejected"
GROUP = "negative-classes"
SERVICES = ["stepfunctions"]

_NAME_MAX = 80
_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_FLOW = json.dumps({
    "StartAt": "Echo",
    "States": {"Echo": {"Type": "Pass", "Parameters": {"seen.$": "$.value"}, "End": True}},
})


def _guarded(undo, *gone: str):
    """Wrap a delete so that only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _rejected(fn) -> tuple[str, str]:
    """Return the (code, message) a refused call carries; raise if the call is accepted."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


def _publish_machine(sfn, name: str, role_arn: str) -> tuple[str, str]:
    """Create and publish version 1, waiting out the new role's propagation with a bounded retry."""
    pause = 2.0
    for attempt in range(10):
        try:
            made = sfn.create_state_machine(
                name=name, definition=_FLOW, roleArn=role_arn, publish=True,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            return made["stateMachineArn"], made["stateMachineVersionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 15.0)
    raise AssertionError("unreachable")


def _drop_machine(sfn, arn: str) -> None:
    """Delete the idle machine and poll until it reads DELETING or is gone, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(15):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine was neither DELETING nor gone after deletion polling")


def _aliases(sfn, machine_arn: str) -> set[str]:
    names: set[str] = set()
    kwargs = {"stateMachineArn": machine_arn}
    while True:
        page = sfn.list_state_machine_aliases(**kwargs)
        names.update(a["stateMachineAliasArn"].rsplit(":", 1)[1] for a in page["stateMachineAliases"])
        if not page.get("nextToken"):
            return names
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateStateMachineAlias accepts an 80-character name that then routes an execution, and
    refuses an 81-character or empty name at validation without creating an alias.
    """
    sfn = ctx.client("stepfunctions")
    unchecked = ctx.client("stepfunctions", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-alias-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine_arn, version_arn = _publish_machine(sfn, ctx.unique_name("sim2real-sfn-alias-"), role_arn)
    ctx.on_cleanup(_guarded(lambda: _drop_machine(sfn, machine_arn), "StateMachineDoesNotExist"))
    routing = [{"stateMachineVersionArn": version_arn, "weight": 100}]

    stem = ctx.unique_name("live-")
    at_limit = stem + "x" * (_NAME_MAX - len(stem))
    over_limit = stem + "y" * (_NAME_MAX + 1 - len(stem))
    assert (len(at_limit), len(over_limit)) == (_NAME_MAX, _NAME_MAX + 1), "name lengths miscomputed"

    got = _rejected(lambda: unchecked.create_state_machine_alias(
        name=over_limit, routingConfiguration=routing))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over_limit}' at 'name' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_NAME_MAX}",
    ), f"an {_NAME_MAX + 1}-character alias name was answered {got!r}"

    got = _rejected(lambda: unchecked.create_state_machine_alias(name="", routingConfiguration=routing))
    assert got == (
        "ValidationException",
        "2 validation errors detected: Value '' at 'name' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1; Value '' at 'name' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: "
        "^(?=.*[a-zA-Z_\\-\\.])[a-zA-Z0-9_\\-\\.]+$",
    ), f"an empty alias name was answered {got!r}"

    # Positive control: the legal neighbour at exactly the limit is created and serves executions.
    alias_arn = sfn.create_state_machine_alias(name=at_limit, routingConfiguration=routing)[
        "stateMachineAliasArn"]
    ctx.on_cleanup(_guarded(lambda: sfn.delete_state_machine_alias(stateMachineAliasArn=alias_arn),
                            "ResourceNotFound"))
    assert alias_arn == f"{machine_arn}:{at_limit}", (
        f"alias ARN does not end in the {_NAME_MAX}-character name: {alias_arn!r}"
    )
    described = sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)
    assert described["name"] == at_limit, f"alias described with name {described['name']!r}"

    run_arn = sfn.start_execution(stateMachineArn=alias_arn, input=json.dumps({"value": "ok"}))[
        "executionArn"]
    for _ in range(25):
        execution = sfn.describe_execution(executionArn=run_arn)
        if execution["status"] != "RUNNING":
            break
        time.sleep(2)
    assert execution["status"] == "SUCCEEDED", f"aliased execution ended {execution['status']!r}"
    assert json.loads(execution["output"]) == {"seen": "ok"}, f"output was {execution['output']!r}"
    assert execution.get("stateMachineAliasArn") == alias_arn, (
        "the execution did not record the alias it was started through"
    )

    # Neither refused name left an alias behind; only the accepted one is listed.
    listed = _aliases(sfn, machine_arn)
    assert listed == {at_limit}, f"aliases on the machine are {sorted(listed)!r}, expected only the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
