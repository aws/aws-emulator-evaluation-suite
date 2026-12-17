"""start-execution-response-arn-and-start-date-agree-with-every-read."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-response-arn-and-start-date-agree-with-every-read"
GROUP = "execution"
SERVICES = ["stepfunctions"]

_DEFINITION = json.dumps({
    "StartAt": "Stamp",
    "States": {"Stamp": {"Type": "Pass", "Result": {"stamped": True}, "End": True}},
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, want_s: float) -> float:
    left = ctx.time_left()
    cap = want_s if left is None else max(5.0, min(want_s, left - 30.0))
    return time.monotonic() + cap


def _create_machine(sfn, name: str, role_arn: str) -> dict:
    """CreateStateMachine with version 1 published, retried while the new role propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=_DEFINITION, roleArn=role_arn, publish=True,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _terminal(ctx, sfn, execution_arn: str) -> dict:
    until = _deadline(ctx, 60.0)
    while True:
        described = sfn.describe_execution(executionArn=execution_arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > until:
            raise AssertionError("a Pass-only execution was still RUNNING at its deadline")
        time.sleep(1)


def _listed(ctx, sfn, machine_arn: str, want: set[str]) -> dict[str, dict]:
    """ListExecutions entries by ARN, polled until every execution in ``want`` is listed."""
    until = _deadline(ctx, 60.0)
    while True:
        entries = {
            e["executionArn"]: e
            for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=machine_arn)
            for e in page["executions"]
        }
        if want <= set(entries) or time.monotonic() > until:
            return entries
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartExecution's executionArn and startDate are the execution's: DescribeExecution,
    ListExecutions and the ExecutionStarted event return the same values, named or not, via an alias.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartExecution.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    role = ctx.unique_name("sim2real-stamp-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    machine_name = ctx.unique_name("sim2real-stamp-sm-")
    created = _create_machine(sfn, machine_name, role_arn)
    machine_arn = created["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda a=machine_arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:{partition}:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:"
        rf"{re.escape(machine_name)}", machine_arn,
    ), f"stateMachineArn has an unexpected form: {machine_arn!r}"
    version_arn = created["stateMachineVersionArn"]
    assert version_arn == f"{machine_arn}:1", f"first published version ARN was {version_arn!r}"

    alias_arn = sfn.create_state_machine_alias(
        name="live", routingConfiguration=[{"stateMachineVersionArn": version_arn, "weight": 100}],
    )["stateMachineAliasArn"]
    ctx.on_cleanup(_teardown(
        lambda a=alias_arn: sfn.delete_state_machine_alias(stateMachineAliasArn=a),
        "ResourceNotFound"))
    assert alias_arn == f"{machine_arn}:live", f"alias ARN was {alias_arn!r}"

    execution_prefix = machine_arn.replace(":stateMachine:", ":execution:", 1)
    run_name = ctx.unique_name("stamp-")
    named = sfn.start_execution(stateMachineArn=machine_arn, name=run_name, input="{}")
    assert named["executionArn"] == f"{execution_prefix}:{run_name}", (
        f"a named start returned executionArn {named['executionArn']!r}, "
        f"expected {execution_prefix + ':' + run_name!r}"
    )
    unnamed = sfn.start_execution(stateMachineArn=alias_arn, input="{}")
    generated = re.fullmatch(re.escape(execution_prefix) + r":([0-9a-f-]{36})", unnamed["executionArn"])
    assert generated, (
        f"an unnamed start through an alias returned executionArn {unnamed['executionArn']!r}, "
        "expected the state machine's execution ARN with a generated UUID name"
    )
    for started in (named, unnamed):
        assert started["startDate"].tzinfo is not None, (
            f"StartExecution returned startDate {started['startDate']!r} without a time zone"
        )
    assert named["executionArn"] != unnamed["executionArn"], "two starts returned one executionArn"

    listed = _listed(ctx, sfn, machine_arn, {named["executionArn"], unnamed["executionArn"]})
    for started, name in ((named, run_name), (unnamed, generated.group(1))):
        arn = started["executionArn"]
        described = _terminal(ctx, sfn, arn)
        assert described["status"] == "SUCCEEDED", f"{name} ended {described['status']!r}"
        assert (described["executionArn"], described["name"]) == (arn, name), (
            f"DescribeExecution names {described['executionArn']!r} / {described['name']!r}, "
            f"expected {arn!r} / {name!r}"
        )
        assert described["startDate"] == started["startDate"], (
            f"DescribeExecution startDate {described['startDate']!r} differs from the "
            f"StartExecution response's {started['startDate']!r}"
        )
        entry = listed.get(arn)
        assert entry is not None, f"ListExecutions does not list {name!r}"
        assert entry["startDate"] == started["startDate"], (
            f"ListExecutions startDate {entry['startDate']!r} differs from the "
            f"StartExecution response's {started['startDate']!r}"
        )
        events = sfn.get_execution_history(executionArn=arn, maxResults=1)["events"]
        assert events and events[0]["type"] == "ExecutionStarted", (
            f"the first history event of {name!r} is {events[0]['type'] if events else None!r}"
        )
        assert events[0]["timestamp"] == started["startDate"], (
            f"ExecutionStarted timestamp {events[0]['timestamp']!r} differs from the "
            f"StartExecution response's startDate {started['startDate']!r}"
        )

    through_alias = sfn.describe_execution(executionArn=unnamed["executionArn"])
    assert (through_alias.get("stateMachineAliasArn"), through_alias.get("stateMachineVersionArn")) == (
        alias_arn, version_arn), (
        f"the alias-started run names alias {through_alias.get('stateMachineAliasArn')!r} and "
        f"version {through_alias.get('stateMachineVersionArn')!r}"
    )
    plain = sfn.describe_execution(executionArn=named["executionArn"])
    assert plain.get("stateMachineAliasArn") is None and plain.get("stateMachineVersionArn") is None, (
        f"the unqualified run names alias {plain.get('stateMachineAliasArn')!r} and "
        f"version {plain.get('stateMachineVersionArn')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
