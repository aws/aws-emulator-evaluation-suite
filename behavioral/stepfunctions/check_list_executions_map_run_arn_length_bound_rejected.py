"""list-executions-map-run-arn-length-bound-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-executions-map-run-arn-length-bound-rejected"
GROUP = "negative-classes"
SERVICES = ["stepfunctions"]

_ARN_MAX = 2000
_ROLE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_GREETING = json.dumps({
    "StartAt": "Greet",
    "States": {"Greet": {"Type": "Pass", "Result": "hello", "ResultPath": "$.greeting", "End": True}},
})


def _until_gone(undo, *missing: str):
    """A cleanup for ``undo`` that tolerates only the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return go


def _answer(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; success raises, quoting the response."""
    try:
        listed = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"ListExecutions accepted the request: {str(listed)[:300]}")


def _new_machine(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, retried with backoff only while the fresh role cannot yet be assumed."""
    wait = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=_GREETING, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(wait)
            wait = min(wait * 1.5, 15.0)
    raise AssertionError("unreachable")


def _remove_machine(sfn, arn: str) -> None:
    """DeleteStateMachine on the idle machine, then poll until it reads DELETING or is gone."""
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
    raise AssertionError("state machine neither DELETING nor gone after the deletion poll")


def _map_run_arn(ctx, machine_name: str, chars: int) -> str:
    """A map-run-shaped ARN on the check's own machine, padded to exactly ``chars`` characters."""
    head = f"arn:aws:states:{ctx.region}:{ctx.account}:mapRun:{machine_name}/"
    tail = ":0f2c6c56-7d4e-4b0e-9a49-3c1d5e8b2a10"
    arn = head + "m" * (chars - len(head) - len(tail)) + tail
    assert len(arn) == chars, f"built a {len(arn)}-character mapRunArn, wanted {chars}"
    return arn


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """ListExecutions lists a machine's own execution, refuses a mapRunArn of 2001 characters at
    length validation, and judges a 2000-character one on what it names instead.
    """
    sfn = ctx.client("stepfunctions")
    plain = ctx.client("stepfunctions", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-mrun-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ROLE_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_until_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine_name = ctx.unique_name("sim2real-sfn-mrun-")
    machine_arn = _new_machine(sfn, machine_name, role_arn)
    ctx.on_cleanup(_until_gone(lambda: _remove_machine(sfn, machine_arn), "StateMachineDoesNotExist"))

    started = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps({"who": "x"}))
    for _ in range(25):
        state = sfn.describe_execution(executionArn=started["executionArn"])
        if state["status"] != "RUNNING":
            break
        time.sleep(2)
    assert state["status"] == "SUCCEEDED", f"execution ended {state['status']!r}"
    assert json.loads(state["output"]) == {"who": "x", "greeting": "hello"}, (
        f"execution output was {state['output']!r}"
    )

    # Positive control: the machine's listing holds exactly its one execution.
    for _ in range(10):
        listed = sfn.list_executions(stateMachineArn=machine_arn)["executions"]
        if listed:
            break
        time.sleep(2)
    assert [e["executionArn"] for e in listed] == [started["executionArn"]], (
        f"ListExecutions returned {len(listed)} execution(s), expected only the one started"
    )

    over = _map_run_arn(ctx, machine_name, _ARN_MAX + 1)
    got = _answer(lambda: plain.list_executions(mapRunArn=over))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'mapRunArn' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_ARN_MAX}",
    ), f"a {_ARN_MAX + 1}-character mapRunArn was answered {(got[0], got[1].replace(over, '<the ARN sent>'))!r}"

    at_limit = _map_run_arn(ctx, machine_name, _ARN_MAX)
    got = _answer(lambda: plain.list_executions(mapRunArn=at_limit))
    assert got == ("ResourceNotFound", f"Resource not found: '{at_limit}'"), (
        f"a {_ARN_MAX}-character mapRunArn naming no map run was answered "
        f"{(got[0], got[1].replace(at_limit, '<the ARN sent>'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
