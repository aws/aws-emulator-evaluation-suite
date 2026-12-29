"""start-execution-name-with-each-forbidden-character-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-name-with-each-forbidden-character-rejected"
GROUP = "execution-name"
SERVICES = ["stepfunctions"]

# White space, brackets, wildcards, every listed special character, one control character
# from each listed range and U+FFFE. Lone surrogates are not sent: they have no UTF-8
# encoding, so no JSON request body can carry one.
_FORBIDDEN = (
    " ", "\t",
    "<", ">", "{", "}", "[", "]",
    "?", "*",
    '"', "#", "%", "\\", "^", "|", "~", "`", "$", "&", ",", ";", ":", "/",
    "\x01", "\x7f", "\x9f", "\ufffe",
)


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {result!r}")


def _delete_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the state machine and wait until it no longer describes, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    # A deleted machine can stay DELETING for minutes; only a running execution still uses
    # the role, so DELETING with none running is as gone as not-found.
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")
            if not running["executions"]:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine is {status!r} {budget_s:.0f}s after its delete")
        time.sleep(2)


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, retried while the new role is not yet assumable by the service."""
    definition = json.dumps({"StartAt": "Done", "States": {"Done": {"Type": "Pass", "End": True}}})
    delay = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _executions(sfn, machine_arn: str) -> list[dict]:
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine_arn)
    return [e for page in pages for e in page["executions"]]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartExecution refuses with InvalidName a name holding white space, a bracket, a wildcard,
    a special character, a control character or U+FFFE, starting nothing, while a name of
    letters, digits, '-', '_' and '.' starts a run.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartExecution.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-behav-sfnname-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    machine_name = ctx.unique_name("sim2real-behav-sfnname-")
    machine_arn = _create_machine(sfn, machine_name, role_arn)
    ctx.on_cleanup(lambda a=machine_arn: _delete_machine(sfn, a, 120.0))
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":stateMachine:{re.escape(machine_name)}",
        machine_arn,
    ), f"CreateStateMachine returned stateMachineArn {machine_arn!r}"

    base = ctx.unique_name("run-")
    allowed = f"{base}-ok_1.v"
    control_arn = sfn.start_execution(stateMachineArn=machine_arn, name=allowed, input="{}")[
        "executionArn"
    ]
    exec_prefix = machine_arn.replace(":stateMachine:", ":execution:")
    assert control_arn == f"{exec_prefix}:{allowed}", (
        f"the accepted name produced executionArn {control_arn!r}"
    )

    observed = {}
    expected = {}
    for ch in _FORBIDDEN:
        name = f"{base}{ch}z"
        observed[ch] = _refusal(
            lambda n=name: sfn.start_execution(stateMachineArn=machine_arn, name=n, input="{}")
        )
        expected[ch] = ("InvalidName", f"Invalid Name: '{name}'")
    wrong = {ch: got for ch, got in observed.items() if got != expected[ch]}
    assert observed == expected, f"names refused otherwise than expected: {wrong!r}"

    # The accepted run is listed; none of the refused names started one.
    left = ctx.time_left()
    left = 120.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60.0))
    while True:
        listed = _executions(sfn, machine_arn)
        names = sorted(e["name"] for e in listed)
        expected_names = [allowed]
        if names == expected_names and all(e["status"] != "RUNNING" for e in listed):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine lists executions {names!r}, expected {expected_names!r}")
        time.sleep(1)
    ended = {e["name"]: e["status"] for e in listed}
    assert set(ended.values()) == {"SUCCEEDED"}, f"the accepted run ended {ended!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
