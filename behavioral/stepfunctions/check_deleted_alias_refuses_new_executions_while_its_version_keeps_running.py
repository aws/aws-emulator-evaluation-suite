"""deleted-alias-refuses-new-executions-while-its-version-keeps-running."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-alias-refuses-new-executions-while-its-version-keeps-running"
GROUP = "alias-deletion"
SERVICES = ["stepfunctions"]

_GREETING = {
    "Comment": "Echoes a fixed greeting next to the caller's input",
    "StartAt": "Greet",
    "States": {
        "Greet": {
            "Type": "Pass",
            "Parameters": {"greeting": "hello", "who.$": "$.who"},
            "End": True,
        }
    },
}

_ASSUME_BY_STATES = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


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


def _create_machine(sfn, name: str, role_arn: str, tag_value: str) -> dict:
    """CreateStateMachine with publish, retried only while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_GREETING),
                roleArn=role_arn,
                type="STANDARD",
                publish=True,
                tags=[{"key": "sim2real", "value": tag_value}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _drop_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it reads DELETING or is gone."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    for _ in range(10):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine neither DELETING nor gone 20s after its delete")


def _alias_gone(sfn, alias_arn: str) -> str:
    """DescribeStateMachineAlias polled until the deleted alias is refused; returns that code."""
    deadline = time.monotonic() + 60
    while True:
        try:
            sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"]
        if time.monotonic() > deadline:
            raise AssertionError("the deleted alias was still described 60s after its delete")
        time.sleep(2)


def _finished(sfn, execution_arn: str, ctx) -> dict:
    """DescribeExecution polled until the execution leaves RUNNING."""
    deadline = time.monotonic() + min(90.0, (ctx.time_left() or 900.0) - 30)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after its wait: {desc['status']!r}")
        time.sleep(1)


def _start_refused(sfn, alias_arn: str, ctx) -> tuple[str, str]:
    """StartExecution through the deleted alias, retried until refused; returns (code, message).

    An execution a start still creates is stopped and waited to a terminal state before a retry.
    """
    for _ in range(12):
        try:
            started = sfn.start_execution(
                stateMachineArn=alias_arn, input=json.dumps({"who": "gone"}))
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        arn = started["executionArn"]
        if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=arn)
        _finished(sfn, arn, ctx)
        time.sleep(2)
    raise AssertionError("StartExecution through the deleted alias still started 12 executions")


def _alias_names(sfn, machine_arn: str) -> set[str]:
    names: set[str] = set()
    token = None
    while True:
        kwargs = {"stateMachineArn": machine_arn}
        if token:
            kwargs["nextToken"] = token
        page = sfn.list_state_machine_aliases(**kwargs)
        names.update(a["stateMachineAliasArn"].rsplit(":", 1)[1] for a in page["stateMachineAliases"])
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Once an alias is deleted it can no longer start executions, while the version it routed to
    still runs, and an execution started through the alias keeps reporting the alias ARN.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_DeleteStateMachineAlias.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-sfn-alias-")
    machine_name = ctx.unique_name("sim2real-behav-sfn-alias-")
    alias_name = "live"

    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_STATES),
        Description="sim2real role assumed by a pass-only workflow",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", (
        "CreateRole returned a role ARN not of the form arn:aws:iam::<account>:role/<name>"
    )

    created = _create_machine(sfn, machine_name, role_arn, CHECK)
    machine_arn = created["stateMachineArn"]
    ctx.on_cleanup(lambda arn=machine_arn: _drop_machine(sfn, arn))
    machine_shape = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{machine_name}"
    assert machine_arn == machine_shape, (
        "CreateStateMachine returned an ARN not of the form "
        "arn:aws:states:<region>:<account>:stateMachine:<name>"
    )
    execution_prefix = f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{machine_name}:"
    version_arn = created["stateMachineVersionArn"]
    assert version_arn == f"{machine_arn}:1", (
        f"publishing on create returned version ARN of shape {version_arn[len(machine_arn):]!r}, "
        "expected the ':1' suffix"
    )

    alias_arn = sfn.create_state_machine_alias(
        name=alias_name,
        routingConfiguration=[{"stateMachineVersionArn": version_arn, "weight": 100}],
    )["stateMachineAliasArn"]
    ctx.on_cleanup(_teardown(
        lambda: sfn.delete_state_machine_alias(stateMachineAliasArn=alias_arn), "ResourceNotFound"))
    assert alias_arn == f"{machine_arn}:{alias_name}", (
        f"alias ARN suffix was {alias_arn[len(machine_arn):]!r}, expected ':{alias_name}'"
    )

    before = sfn.start_execution(stateMachineArn=alias_arn, input=json.dumps({"who": "alias"}))
    assert before["executionArn"].startswith(execution_prefix), (
        "StartExecution through the alias returned an execution ARN not under "
        "arn:aws:states:<region>:<account>:execution:<machine name>:"
    )
    routed = _finished(sfn, before["executionArn"], ctx)
    assert routed["status"] == "SUCCEEDED", f"execution through the alias ended {routed['status']!r}"
    assert json.loads(routed["output"]) == {"greeting": "hello", "who": "alias"}, (
        f"execution through the alias produced {routed['output']!r}"
    )

    sfn.delete_state_machine_alias(stateMachineAliasArn=alias_arn)

    code = _alias_gone(sfn, alias_arn)
    assert code == "ResourceNotFound", f"DescribeStateMachineAlias after delete raised {code!r}"
    listed = _alias_names(sfn, machine_arn)
    for _ in range(15):
        if alias_name not in listed:
            break
        time.sleep(2)
        listed = _alias_names(sfn, machine_arn)
    assert alias_name not in listed, "ListStateMachineAliases still lists the deleted alias"

    code, message = _start_refused(sfn, alias_arn, ctx)
    assert code == "StateMachineDoesNotExist", (
        f"StartExecution through the deleted alias raised {code!r} ({message!r}), "
        "expected StateMachineDoesNotExist"
    )
    assert message == f"State Machine Alias Does Not Exist: '{alias_arn}'", (
        f"StartExecution through the deleted alias said {message!r}"
    )

    version = sfn.describe_state_machine(stateMachineArn=version_arn)
    assert version["stateMachineArn"] == version_arn, (
        "DescribeStateMachine on the version did not echo the version ARN"
    )
    after = sfn.start_execution(stateMachineArn=version_arn, input=json.dumps({"who": "version"}))
    assert after["executionArn"].startswith(execution_prefix), (
        "StartExecution of the version returned an execution ARN not under "
        "arn:aws:states:<region>:<account>:execution:<machine name>:"
    )
    direct = _finished(sfn, after["executionArn"], ctx)
    assert direct["status"] == "SUCCEEDED", f"execution of the version ended {direct['status']!r}"
    assert json.loads(direct["output"]) == {"greeting": "hello", "who": "version"}, (
        f"execution of the version produced {direct['output']!r}"
    )
    assert "stateMachineAliasArn" not in direct, (
        "an execution started by version ARN reports an alias ARN"
    )

    history = sfn.describe_execution(executionArn=before["executionArn"])
    assert history.get("stateMachineAliasArn") == alias_arn, (
        "the execution started through the alias no longer reports the alias ARN after its delete"
    )
    assert history.get("stateMachineVersionArn") == version_arn, (
        "the execution started through the alias does not report the version it ran"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
