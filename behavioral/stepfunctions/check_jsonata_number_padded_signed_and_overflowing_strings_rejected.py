"""jsonata-number-padded-signed-and-overflowing-strings-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-number-padded-signed-and-overflowing-strings-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_DELETE_WAIT_S = 900.0

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

_EXPR = "$number($states.input.text)"

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Coerce",
    "States": {
        "Coerce": {"Type": "Pass", "Output": {"value": "{% " + _EXPR + " %}"}, "Next": "Done"},
        "Done": {"Type": "Succeed"},
    },
}

# Each refused string beside the legal neighbour it differs from by one character or digit.
_ACCEPTED = [("12", 12, True), ("007", 7, True), ("1E2", 100, False), ("-1e-2", -0.01, False),
             ("0.5", 0.5, False), ("1e300", 1e300, False)]
_REFUSED = [" 12", "12 ", "+12", ".5", "5.", "1e400"]


def _wait_s(ctx, cap_s: float = 120.0) -> float:
    """How long one wait may run: at most ``cap_s``, and inside what the runner leaves."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _undo(fn, *gone: str):
    """A cleanup that runs ``fn``; it returns quietly only on the resource's own not-found codes."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _drop_machine(ctx, sfn, arn: str, cap_s: float = 45.0) -> None:
    """Delete the machine and read it until it is not found, so its role is removed after it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the state machine still describes after its delete")
        time.sleep(2)


def _drop_role(sfn, iam, role: str, machines: list) -> None:
    """Delete the role only once none of ``machines`` still describes; otherwise raise, keeping it."""
    for arn in machines:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                continue
            raise
        raise AssertionError("a state machine using the role still describes, so the role is kept")
    iam.delete_role(RoleName=role)


def _make_machine(sfn, name: str, role_arn: str) -> str:
    """Create the machine; IAM can refuse a role this new until it has propagated."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _finish(ctx, sfn, machine_arn: str, name: str, text: str) -> dict:
    """Start one execution on ``{"text": text}`` and describe it until it leaves RUNNING."""
    started = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps({"text": text}))["executionArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:[a-z0-9-]+:\d{{12}}:execution:{re.escape(name)}:[0-9a-f-]{{36}}",
        started,
    ), f"StartExecution returned an execution ARN of unexpected form: {started!r}"
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        desc = sfn.describe_execution(executionArn=started)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution was still RUNNING after {_wait_s(ctx)}s")
        time.sleep(1)


def _states_entered(sfn, execution_arn: str) -> list:
    """The names of the states the execution's history shows as entered, oldest first."""
    names = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn):
        for event in page["events"]:
            entered = event.get("stateEnteredEventDetails")
            if entered:
                names.append(entered["name"])
    return names


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """$number casts "12", "007", "1E2", "-1e-2", "0.5" and "1e300", but a padded, plus-signed,
    bare-point or overflowing string fails the execution with States.QueryEvaluationError.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-cast-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(_undo(lambda: _drop_role(sfn, iam, role, machines), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-sfn-cast-")
    machine = _make_machine(sfn, name, role_arn)
    machines.append(machine)
    ctx.on_cleanup(_undo(lambda: _drop_machine(ctx, sfn, machine), "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:[a-z0-9-]+:\d{{12}}:stateMachine:{re.escape(name)}", machine
    ), f"CreateStateMachine returned an ARN of unexpected form: {machine!r}"

    for text, want, integral in _ACCEPTED:
        desc = _finish(ctx, sfn, machine, name, text)
        assert desc["status"] == "SUCCEEDED", (
            f"$number({text!r}) ended {desc['status']!r}: {desc.get('error')!r} "
            f"{desc.get('cause')!r}"
        )
        raw = json.loads(desc["output"], parse_int=lambda t: ("int", t),
                         parse_float=lambda t: ("float", t))["value"]
        got = float(raw[1]) if isinstance(raw, tuple) else raw
        assert got == want, f"$number({text!r}) gave {raw!r}, expected {want!r}"
        if integral:
            assert raw == ("int", str(want)), (
                f"$number({text!r}) gave {raw!r}, expected the JSON integer {want}"
            )
        entered = _states_entered(sfn, desc["executionArn"])
        assert entered == ["Coerce", "Done"], (
            f"after $number({text!r}) the history entered {entered!r}, expected Coerce then Done"
        )

    for text in _REFUSED:
        desc = _finish(ctx, sfn, machine, name, text)
        got = (desc["status"], desc.get("error"))
        assert got == ("FAILED", "States.QueryEvaluationError"), (
            f"$number({text!r}) ended {got!r}, expected FAILED with States.QueryEvaluationError"
        )
        cause = desc.get("cause") or ""
        assert "D3030: Unable to cast value to a number" in cause, (
            f"$number({text!r}) failed with cause {cause!r}, expected the D3030 cast failure"
        )
        assert "output" not in desc, f"$number({text!r}) still produced {desc['output']!r}"
        entered = _states_entered(sfn, desc["executionArn"])
        assert entered == ["Coerce"], (
            f"after $number({text!r}) failed the history entered {entered!r}, expected only Coerce"
        )

    # A STANDARD machine can stay DELETING for minutes; the role must outlive it.
    _drop_machine(ctx, sfn, machine, _DELETE_WAIT_S)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
