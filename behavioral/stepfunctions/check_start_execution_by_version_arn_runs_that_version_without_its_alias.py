"""start-execution-by-version-arn-runs-that-version-without-its-alias."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-by-version-arn-runs-that-version-without-its-alias"
GROUP = "versioning"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _definition(label: str) -> str:
    """One Pass state that stamps ``label`` beside the execution input."""
    return json.dumps({
        "StartAt": "Stamp",
        "States": {
            "Stamp": {
                "Type": "Pass",
                "Parameters": {"label": label, "given.$": "$"},
                "End": True,
            }
        },
    })


def _teardown(undo, *gone_codes: str):
    """Cleanup that runs ``undo``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _remove_machine(sfn, arn: str) -> None:
    """Delete the machine, then read until it reads DELETING or is gone; no run of it is still going."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + 40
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
    raise AssertionError("state machine neither DELETING nor gone 40 s after DeleteStateMachine")


def _create_machine(sfn, name: str, role_arn: str) -> dict:
    """CreateStateMachine with publish, retried while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=_definition("first"), type="STANDARD",
                publish=True, tags=[{"key": "sim2real", "value": CHECK}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _arn(ctx, resource: str) -> str:
    """The pattern of a Step Functions ARN in this Region and account for ``resource``."""
    return rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{re.escape(resource)}"


def _finish(ctx, sfn, execution_arn: str) -> dict:
    """DescribeExecution once the execution has left RUNNING."""
    left = ctx.time_left()
    limit = 120.0 if left is None else max(5.0, min(120.0, left - 30))
    deadline = time.monotonic() + limit
    while True:
        described = sfn.describe_execution(executionArn=execution_arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {limit:.0f} s")
        time.sleep(1)


def _run(ctx, sfn, target: str, machine_name: str, marker: str) -> dict:
    run_name = ctx.unique_name("sim2real-ver-run-")
    started = sfn.start_execution(
        stateMachineArn=target, name=run_name, input=json.dumps({"marker": marker}),
    )
    ctx.on_cleanup(_teardown(
        lambda a=started["executionArn"]: sfn.stop_execution(executionArn=a),
        "ExecutionDoesNotExist",
    ))
    assert re.fullmatch(_arn(ctx, f"execution:{machine_name}:{run_name}"), started["executionArn"]), (
        f"the run started through {target!r} returned executionArn {started['executionArn']!r}"
    )
    return _finish(ctx, sfn, started["executionArn"])


def _alias_listing(sfn, alias_arn: str) -> set:
    """Every execution ARN ListExecutions reports for the alias, all pages."""
    seen = set()
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=alias_arn):
        seen.update(e["executionArn"] for e in page["executions"])
    return seen


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A version ARN runs that version's frozen definition and is tied to the version only, never to an
    alias that points at it; the unqualified ARN runs the latest revision tied to no version, even
    once a version holds that same revision.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-ver-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    machine_name = ctx.unique_name("sim2real-ver-sm-")
    created = _create_machine(sfn, machine_name, role_arn)
    machine_arn = created["stateMachineArn"]
    ctx.on_cleanup(lambda a=machine_arn: _remove_machine(sfn, a))
    assert re.fullmatch(_arn(ctx, f"stateMachine:{machine_name}"), machine_arn), (
        f"CreateStateMachine returned stateMachineArn {machine_arn!r}"
    )
    first_version = created["stateMachineVersionArn"]
    assert first_version == f"{machine_arn}:1", f"first published version ARN was {first_version!r}"

    alias_arn = sfn.create_state_machine_alias(
        name="current", routingConfiguration=[{"stateMachineVersionArn": first_version, "weight": 100}],
    )["stateMachineAliasArn"]
    ctx.on_cleanup(_teardown(
        lambda a=alias_arn: sfn.delete_state_machine_alias(stateMachineAliasArn=a), "ResourceNotFound",
    ))
    assert re.fullmatch(_arn(ctx, f"stateMachine:{machine_name}:current"), alias_arn), (
        f"CreateStateMachineAlias returned stateMachineAliasArn {alias_arn!r}"
    )

    sfn.update_state_machine(stateMachineArn=machine_arn, definition=_definition("second"))

    by_version = _run(ctx, sfn, first_version, machine_name, "v1")
    assert by_version["status"] == "SUCCEEDED", f"version-1 run ended {by_version['status']!r}"
    assert json.loads(by_version["output"]) == {"label": "first", "given": {"marker": "v1"}}, (
        f"the version-1 run produced {by_version['output']!r}; it must run version 1's definition"
    )
    assert by_version.get("stateMachineVersionArn") == first_version, (
        f"the version-1 run reports stateMachineVersionArn {by_version.get('stateMachineVersionArn')!r}"
    )
    assert "stateMachineAliasArn" not in by_version, (
        f"a run started by version ARN reports alias {by_version.get('stateMachineAliasArn')!r}"
    )

    latest = _run(ctx, sfn, machine_arn, machine_name, "latest")
    assert latest["status"] == "SUCCEEDED", f"unqualified run ended {latest['status']!r}"
    assert json.loads(latest["output"]) == {"label": "second", "given": {"marker": "latest"}}, (
        f"the unqualified run produced {latest['output']!r}; it must run the updated definition"
    )
    assert "stateMachineVersionArn" not in latest, (
        f"an unqualified run reports version {latest.get('stateMachineVersionArn')!r}"
    )

    second_version = sfn.publish_state_machine_version(stateMachineArn=machine_arn)[
        "stateMachineVersionArn"
    ]
    assert second_version == f"{machine_arn}:2", f"second version ARN was {second_version!r}"

    latest_again = _run(ctx, sfn, machine_arn, machine_name, "latest-again")
    assert json.loads(latest_again["output"]) == {"label": "second", "given": {"marker": "latest-again"}}, (
        f"the second unqualified run produced {latest_again['output']!r}"
    )
    assert "stateMachineVersionArn" not in latest_again, (
        "an unqualified run is tied to version "
        f"{latest_again.get('stateMachineVersionArn')!r} because that version holds the same revision"
    )

    by_second = _run(ctx, sfn, second_version, machine_name, "v2")
    assert json.loads(by_second["output"]) == {"label": "second", "given": {"marker": "v2"}}, (
        f"the version-2 run produced {by_second['output']!r}"
    )
    assert by_second.get("stateMachineVersionArn") == second_version, (
        f"the version-2 run reports stateMachineVersionArn {by_second.get('stateMachineVersionArn')!r}"
    )

    through_alias = _run(ctx, sfn, alias_arn, machine_name, "alias")
    assert json.loads(through_alias["output"]) == {"label": "first", "given": {"marker": "alias"}}, (
        f"the alias run produced {through_alias['output']!r}; the alias routes to version 1"
    )
    assert (through_alias.get("stateMachineAliasArn"), through_alias.get("stateMachineVersionArn")) == (
        alias_arn, first_version,
    ), (
        f"the alias run reports alias {through_alias.get('stateMachineAliasArn')!r} and version "
        f"{through_alias.get('stateMachineVersionArn')!r}"
    )

    deadline = time.monotonic() + 60
    listed = _alias_listing(sfn, alias_arn)
    while through_alias["executionArn"] not in listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _alias_listing(sfn, alias_arn)
    assert through_alias["executionArn"] in listed, "ListExecutions on the alias never listed its own run"
    assert by_version["executionArn"] not in listed, (
        "ListExecutions on the alias lists the run started by the version ARN it points to"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
