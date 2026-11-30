"""base64-encode-with-zero-or-two-arguments-rejected-at-run-time."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "base64-encode-with-zero-or-two-arguments-rejected-at-run-time"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_FORMS = {
    "OneArg": "States.Base64Encode($.text)",
    "NoArg": "States.Base64Encode()",
    "TwoArgs": "States.Base64Encode($.text, $.text)",
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _guarded(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return call


def _retire_machine(sfn, arn, budget_s):
    """Delete the machine and poll until DescribeStateMachine no longer finds it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still deleting {budget_s:.0f}s after the delete")
        time.sleep(2.0)


def _drop_role_once_machines_gone(iam, sfn, role_name, machines):
    """Delete the role only after every machine made with it is gone; otherwise keep it and raise."""
    for arn in machines:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                continue
            raise
        raise AssertionError("a state machine made with the role is still deleting; role kept")
    try:
        iam.delete_role(RoleName=role_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _definition():
    choices = [{"Variable": "$.form", "StringEquals": k, "Next": k} for k in _FORMS]
    states = {"Pick": {"Type": "Choice", "Choices": choices, "Default": "OneArg"}}
    for name, expr in _FORMS.items():
        states[name] = {"Type": "Pass", "Parameters": {"encoded.$": expr}, "End": True}
    return {"StartAt": "Pick", "States": states}


def _make_machine(ctx, sfn, role_arn, definition, machines):
    """CreateStateMachine, retrying only while the new role's trust is not yet visible."""
    name = ctx.unique_name("sim2real-b64arity-")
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
            # IAM exposes no readiness signal for a new trust policy; back off from 1 s.
            time.sleep(min(2.0 ** attempt, 8.0))
            continue
        machines.append(arn)
        ctx.on_cleanup(lambda a=arn: _retire_machine(sfn, a, 40.0))
        return arn
    raise AssertionError(f"CreateStateMachine never accepted the new role: {last!r}")


def _stop_unless_done(sfn, arn):
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="cleanup")


def _execute(ctx, sfn, machine_arn, payload):
    """StartExecution, then poll DescribeExecution until the run is no longer RUNNING."""
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("run-"), input=json.dumps(payload)
    )["executionArn"]
    ctx.on_cleanup(_guarded(lambda a=exec_arn: _stop_unless_done(sfn, a), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) / 3))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1.0)


def _events(sfn, exec_arn):
    out = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        out.extend(page["events"])
    return out


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.Base64Encode takes exactly one argument: a definition calling it with none or two is
    accepted, and each such execution fails with States.Runtime, while one argument encodes UTF-8.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    definition = _definition()

    verdict = sfn.validate_state_machine_definition(
        definition=json.dumps(definition), type="STANDARD"
    )
    assert (verdict["result"], verdict["diagnostics"]) == ("OK", []), (
        f"argument counts are checked only when the call runs; validation said {verdict!r}"
    )

    role_name = ctx.unique_name("sim2real-b64arity-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda: _drop_role_once_machines_gone(iam, sfn, role_name, machines))
    machine_arn = _make_machine(ctx, sfn, role_arn, definition, machines)

    text = "naïve café ✓ 漢字"
    good = _execute(ctx, sfn, machine_arn, {"form": "OneArg", "text": text})
    want = base64.b64encode(text.encode("utf-8")).decode("ascii")
    assert good["status"] == "SUCCEEDED", (
        f"one argument must encode, got {good['status']!r} {good.get('error')!r} {good.get('cause')!r}"
    )
    assert json.loads(good["output"]) == {"encoded": want}, (
        f"expected the base64 of the UTF-8 bytes {want!r}, got {good.get('output')!r}"
    )

    for form in ("NoArg", "TwoArgs"):
        bad = _execute(ctx, sfn, machine_arn, {"form": form, "text": text})
        assert bad["status"] == "FAILED", (
            f"{_FORMS[form]} must fail the execution, got {bad['status']!r} {bad.get('output')!r}"
        )
        history = _events(sfn, bad["executionArn"])
        entered = [e["id"] for e in history if e["type"] == "PassStateEntered"
                   and e["stateEnteredEventDetails"]["name"] == form]
        assert len(entered) == 1, (
            f"expected one PassStateEntered for {form}, history was {[e['type'] for e in history]!r}"
        )
        expected = ("States.Runtime", (
            f"An error occurred while executing the state '{form}' (entered at the event id "
            f"#{entered[0]}). There was an error while evaluating the intrinsic function: "
            f"{_FORMS[form]}. Invalid arguments in States.Base64Encode"
        ))
        got = (bad.get("error"), bad.get("cause"))
        assert got == expected, f"expected {expected!r}, got {got!r}"
        exited = [e["type"] for e in history if e["type"] == "PassStateExited"]
        assert exited == [], f"the failing state must not exit with output, history had {exited!r}"
        assert bad.get("output") is None, f"a failed encode left output {bad.get('output')!r}"

    # A deleted machine stays DELETING for minutes; wait it out so the role outlives it.
    _retire_machine(sfn, machine_arn, max(30.0, _time_left(ctx) - 45.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
