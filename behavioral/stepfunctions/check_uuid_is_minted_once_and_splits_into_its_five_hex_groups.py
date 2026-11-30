"""uuid-is-minted-once-and-splits-into-its-five-hex-groups."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "uuid-is-minted-once-and-splits-into-its-five-hex-groups"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_HEX_GROUP = re.compile(r"^[0-9a-f]+$")

_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _wait_budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 20.0))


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


def _machine_role(ctx) -> str:
    """A role Step Functions may assume; Pass states need no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-uuidmint-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_STATES_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_machine_and_wait(sfn, arn: str, budget_s: float = 45.0) -> None:
    """Delete the machine and poll until it reads DELETING or is gone, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine not DELETING {budget_s:.0f}s after delete")
        time.sleep(2.0)


def _create_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create a STANDARD machine, retrying while the new role's trust is not yet visible."""
    name = ctx.unique_name("sim2real-uuidmint-sm-")
    last = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc
            time.sleep(min(2.0 * (attempt + 1), 8.0))
            continue
        ctx.on_cleanup(lambda a=arn: _delete_machine_and_wait(sfn, a))
        return arn
    raise AssertionError(f"CreateStateMachine refused the new role after 10 attempts: {last!r}")


def _finish(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("uuidmint-run-"),
        input=json.dumps(payload),
    )["executionArn"]
    budget = _wait_budget(ctx, 90.0)
    deadline = time.monotonic() + budget
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget:.0f}s")
        time.sleep(1.0)


def _exited_output(sfn, exec_arn: str, state: str) -> dict:
    """The output the history records for ``state`` leaving, read apart from DescribeExecution."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    outs = [e["stateExitedEventDetails"]["output"] for page in pages for e in page["events"]
            if e["type"] == "PassStateExited" and e["stateExitedEventDetails"]["name"] == state]
    assert len(outs) == 1, f"expected one exit from {state!r}, found {len(outs)}"
    return json.loads(outs[0])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.UUID yields a lowercase v4 UUID whose '-' groups are 8-4-4-4-12 hex digits; once
    placed in the state data it is carried unchanged, and each execution mints its own.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _machine_role(ctx)
    definition = {
        "StartAt": "Mint",
        "States": {
            "Mint": {"Type": "Pass", "Parameters": {"token.$": "States.UUID()"},
                     "ResultPath": "$.minted", "Next": "Inspect"},
            "Inspect": {
                "Type": "Pass",
                "Parameters": {
                    "token.$": "$.minted.token",
                    "groups.$": "States.StringSplit($.minted.token, '-')",
                    "group_count.$": "States.ArrayLength(States.StringSplit($.minted.token, '-'))",
                },
                "ResultPath": "$.inspected",
                "End": True,
            },
        },
    }
    machine_arn = _create_machine(ctx, sfn, definition, role_arn)

    tokens = []
    for label in ("first", "second"):
        desc = _finish(ctx, sfn, machine_arn, {"label": label})
        assert desc["status"] == "SUCCEEDED", (
            f"{label} execution ended {desc['status']!r}: error={desc.get('error')!r} "
            f"cause={desc.get('cause')!r}"
        )
        out = json.loads(desc["output"])
        token = out["minted"]["token"]
        groups = out["inspected"]["groups"]
        assert groups == token.split("-"), f"StringSplit gave {groups!r} for {token!r}"
        assert [len(g) for g in groups] == [8, 4, 4, 4, 12], f"group lengths of {token!r}"
        assert all(_HEX_GROUP.match(g) for g in groups), f"non lowercase-hex group in {token!r}"
        assert groups[2][0] == "4", f"version digit of {token!r} is {groups[2][0]!r}, not '4'"
        assert groups[3][0] in "89ab", f"variant digit of {token!r} is {groups[3][0]!r}"
        assert out["inspected"]["group_count"] == 5, f"group count {out['inspected']!r}"
        assert out["inspected"]["token"] == token, (
            f"the token read by the next state {out['inspected']['token']!r} != {token!r}"
        )
        recorded = _exited_output(sfn, desc["executionArn"], "Mint")["minted"]["token"]
        assert recorded == token, f"history records {recorded!r} leaving Mint, output has {token!r}"
        assert out["label"] == label, f"the input label came back as {out['label']!r}"
        tokens.append(token)

    assert tokens[0] != tokens[1], f"two executions minted the same UUID {tokens[0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
