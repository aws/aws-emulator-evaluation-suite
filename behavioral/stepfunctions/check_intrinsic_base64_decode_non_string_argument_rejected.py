"""intrinsic-base64-decode-non-string-argument-rejected."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-base64-decode-non-string-argument-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

# Each state decodes one argument; only the string one is of the documented type.
_ARGS = {
    "FromString": "States.Base64Decode($.encoded)",
    "FromLiteralNumber": "States.Base64Decode(123)",
    "FromNumberPath": "States.Base64Decode($.count)",
    "FromObjectPath": "States.Base64Decode($.record)",
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _drop(fn, *absent: str):
    """Cleanup callable that tolerates only the given not-found codes."""

    def inner() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent:
                return
            raise

    return inner


def _wind_down(sfn, machine_arn: str, allow_s: float) -> None:
    """Stop running executions, delete the machine and wait until reads answer not-found."""
    paginator = sfn.get_paginator("list_executions")
    for page in paginator.paginate(stateMachineArn=machine_arn, statusFilter="RUNNING"):
        for run_ in page["executions"]:
            sfn.stop_execution(executionArn=run_["executionArn"])
    sfn.delete_state_machine(stateMachineArn=machine_arn)
    until = time.monotonic() + allow_s
    nap = 2.0
    while True:
        try:
            phase = sfn.describe_state_machine(stateMachineArn=machine_arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > until:
            raise AssertionError(f"machine reads {phase!r} {allow_s:.0f}s after it was deleted")
        time.sleep(nap)
        nap = min(nap * 1.5, 10.0)


def _drop_role_after(iam, sfn, role_name: str, made: list) -> None:
    """The role is deleted only when every machine made with it reads as not found."""
    for arn in made:
        try:
            phase = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                continue
            raise
        raise AssertionError(f"not deleting the role: a machine made with it is {phase!r}")
    iam.delete_role(RoleName=role_name)


def _make_role(ctx, iam, sfn, made: list) -> str:
    role_name = ctx.unique_name("sim2real-b64d-role-")
    doc = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    })
    arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=doc,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: _drop_role_after(iam, sfn, role_name, made), "NoSuchEntity"))
    return arn


def _make_machine(sfn, name: str, definition: dict, role_arn: str) -> str:
    """CreateStateMachine with a bounded backoff while the new role propagates."""
    for i in range(8):
        try:
            resp = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            return resp["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or i == 7:
                raise
            time.sleep(min(2 ** i, 15))
    raise AssertionError("no state machine after the bounded create attempts")


def _execute(ctx, sfn, machine_arn: str, body: dict) -> tuple[str, dict]:
    arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(body))["executionArn"]
    stop_at = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 60.0))
    while True:
        state = sfn.describe_execution(executionArn=arn)
        if state["status"] != "RUNNING":
            return arn, state
        if time.monotonic() > stop_at:
            raise AssertionError(f"the {body['pick']!r} execution did not finish")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.Base64Decode of a number literal, a number or an object fails the execution with
    States.Runtime and leaves the state unexited; a Base64 string argument decodes to its text.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    made: list = []
    role_arn = _make_role(ctx, ctx.client("iam"), sfn, made)

    states: dict = {
        "Select": {
            "Type": "Choice",
            "Choices": [{"Variable": "$.pick", "StringEquals": k, "Next": k} for k in _ARGS],
        }
    }
    for key, expr in _ARGS.items():
        states[key] = {"Type": "Pass", "Parameters": {"plain.$": expr}, "End": True}
    machine = _make_machine(
        sfn, ctx.unique_name("sim2real-b64d-"), {"StartAt": "Select", "States": states}, role_arn
    )
    made.append(machine)
    ctx.on_cleanup(_drop(lambda: _wind_down(sfn, machine, 25.0), "StateMachineDoesNotExist"))

    text = ctx.unique_name("decoded text ")
    body = {
        "encoded": base64.b64encode(text.encode()).decode(),
        "count": 123,
        "record": {"encoded": base64.b64encode(b"inner").decode()},
    }

    _, good = _execute(ctx, sfn, machine, {**body, "pick": "FromString"})
    assert good["status"] == "SUCCEEDED", (
        f"decoding a Base64 string must succeed, got {good['status']!r} "
        f"error={good.get('error')!r} cause={good.get('cause')!r}"
    )
    plain = json.loads(good["output"])["plain"]
    assert plain == text, f"States.Base64Decode returned {plain!r}, expected {text!r}"

    for key in ("FromLiteralNumber", "FromNumberPath", "FromObjectPath"):
        expr = _ARGS[key]
        arn, bad = _execute(ctx, sfn, machine, {**body, "pick": key})
        assert bad["status"] == "FAILED", (
            f"{expr} must fail the execution, got {bad['status']!r} output={bad.get('output')!r}"
        )
        assert bad.get("error") == "States.Runtime", (
            f"{expr} must fail with 'States.Runtime', got {bad.get('error')!r}"
        )
        ending = (
            f"There was an error while evaluating the intrinsic function: {expr}. "
            "Invalid arguments in States.Base64Decode"
        )
        cause = bad.get("cause") or ""
        assert cause.endswith(ending), f"cause for {expr} should end with {ending!r}, got {cause!r}"
        assert bad.get("output") is None, f"{expr} left output {bad.get('output')!r}"

        events = [ev for page in sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
                  for ev in page["events"]]
        kinds = [ev["type"] for ev in events]
        assert "PassStateEntered" in kinds and "PassStateExited" not in kinds, (
            f"{expr}: the Pass state must be entered and never exited, history types {kinds!r}"
        )
        assert kinds[-1] == "ExecutionFailed", f"{expr}: history ends with {kinds[-1]!r}"
        details = events[-1]["executionFailedEventDetails"]
        assert details.get("error") == "States.Runtime", f"{expr}: ExecutionFailed details {details!r}"

    # Waiting out the deletion here keeps the role alive until no machine made with it exists.
    _wind_down(sfn, machine, max(30.0, min(240.0, _time_left(ctx) - 45.0)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
