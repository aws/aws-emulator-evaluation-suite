"""test-state-json-to-string-edge-values-match-the-execution."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-json-to-string-edge-values-match-the-execution"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_KEYS = ("noKeys", "noItems", "zero", "oneItem", "blank", "unicode")
_STATE = {
    "Type": "Pass",
    "Parameters": {f"{k}.$": f"States.JsonToString($.{k})" for k in _KEYS},
    "End": True,
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role_for_states(ctx) -> str:
    """A role with no permissions that Step Functions may assume for a Pass-only machine."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-tsjs-role-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(policy),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if not re.fullmatch(rf"arn:[^:]+:iam::{re.escape(ctx.account)}:role/{re.escape(name)}", arn):
        raise AssertionError(
            "CreateRole returned an ARN not shaped arn:<partition>:iam::<account>:role/<name sent>"
        )
    return arn


def _remove_machine(sfn, arn: str) -> None:
    """Delete the machine and read it until it is gone or DELETING, before its role goes."""
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    deadline = time.monotonic() + 60.0
    while True:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] != "ACTIVE":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine still ACTIVE 60s after its delete")
        time.sleep(2)


def _one_state_machine(ctx, sfn, role_arn: str) -> str:
    """EXPRESS machine of the state; a role IAM has not propagated yet is retried, bounded."""
    body = json.dumps({"StartAt": "Encode", "States": {"Encode": _STATE}})
    name = ctx.unique_name("sim2real-tsjs-sm-")
    backoff = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=body, roleArn=role_arn, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(backoff)
            backoff = min(backoff * 2, 8.0)
            continue
        ctx.on_cleanup(lambda a=arn: _remove_machine(sfn, a))
        if not re.fullmatch(
            rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}:stateMachine:"
            rf"{re.escape(name)}",
            arn,
        ):
            raise AssertionError(
                "CreateStateMachine returned an ARN not shaped "
                "arn:<partition>:states:<region>:<account>:stateMachine:<name sent>"
            )
        return arn
    raise AssertionError("CreateStateMachine never accepted the new role")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """TestState serializes an empty object and array, zero, a one-item array, an empty string and
    non-ASCII text with States.JsonToString to the same compact JSON text a real execution returns.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/test-state-isolation.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _one_state_machine(ctx, sfn, _role_for_states(ctx))

    text = "Øre 日本 \U0001f389"
    values = {
        "noKeys": {},
        "noItems": [],
        "zero": 0,
        "oneItem": [{"k": "v"}],
        "blank": "",
        "unicode": {"t": text},
    }
    expected = {k: json.dumps(v, separators=(",", ":"), ensure_ascii=False)
                for k, v in values.items()}
    payload = json.dumps(values)

    tested = sfn.test_state(definition=json.dumps(_STATE), input=payload, inspectionLevel="DEBUG")
    assert tested["status"] == "SUCCEEDED", (
        f"TestState ended {tested['status']!r}: error={tested.get('error')!r} "
        f"cause={tested.get('cause')!r}"
    )
    from_test = json.loads(tested["output"])
    assert from_test == expected, f"TestState serialized {from_test!r}, expected {expected!r}"
    params = json.loads(tested["inspectionData"]["afterParameters"])
    assert params == expected, f"TestState afterParameters was {params!r}, expected {expected!r}"

    ran = sfn.start_sync_execution(stateMachineArn=machine, input=payload)
    assert ran["status"] == "SUCCEEDED", (
        f"the execution ended {ran['status']!r}: error={ran.get('error')!r} "
        f"cause={ran.get('cause')!r}"
    )
    from_run = json.loads(ran["output"])
    assert from_run == from_test, (
        f"the execution serialized {from_run!r}, TestState serialized {from_test!r}"
    )
    decoded = {k: json.loads(v) for k, v in from_run.items()}
    assert decoded == values, f"the serialized text decodes to {decoded!r}, sent {values!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
