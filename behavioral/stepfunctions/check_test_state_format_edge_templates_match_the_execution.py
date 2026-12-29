"""test-state-format-edge-templates-match-the-execution."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-format-edge-templates-match-the-execution"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_STATE = {
    "Type": "Pass",
    "Parameters": {
        "empty.$": "States.Format('')",
        "accented.$": "States.Format('ça va, {} ☃', $.name)",
        "zero.$": "States.Format('count={}', $.zero)",
        "blankArg.$": "States.Format('[{}]', $.blank)",
        "nullArg.$": "States.Format('{} end', $.absentValue)",
    },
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


def _trusting_role(ctx) -> str:
    """A role Step Functions can assume, carrying no permissions: Pass states call nothing."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-tsfe-role-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if not re.fullmatch(rf"arn:[^:]+:iam::{re.escape(ctx.account)}:role/{re.escape(name)}", arn):
        raise AssertionError(
            "CreateRole returned an ARN not shaped arn:<partition>:iam::<account>:role/<name sent>"
        )
    return arn


def _delete_and_settle(sfn, arn: str) -> None:
    """Delete the machine and wait for it to leave ACTIVE so the role is deleted after it."""
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    deadline = time.monotonic() + 60.0
    while True:
        try:
            state = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
            return
        if state != "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError("state machine still ACTIVE 60s after its delete")
        time.sleep(2)


def _express_of_state(ctx, sfn, role_arn: str) -> str:
    """Create an EXPRESS machine of the state, retrying AccessDenied while the role propagates."""
    body = json.dumps({"StartAt": "Render", "States": {"Render": _STATE}})
    name = ctx.unique_name("sim2real-tsfe-sm-")
    nap = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=body, roleArn=role_arn, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(nap)
            nap = min(nap * 2, 8.0)
            continue
        ctx.on_cleanup(lambda a=arn: _delete_and_settle(sfn, a))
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
    """TestState renders States.Format edges (an empty template, non-ASCII text, zero, an empty
    string and null arguments) to exactly the strings a real execution of the same state returns.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/test-state-isolation.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _express_of_state(ctx, sfn, _trusting_role(ctx))

    name = "Renée"
    payload = json.dumps({"name": name, "zero": 0, "blank": "", "absentValue": None})
    expected = {
        "empty": "",
        "accented": f"ça va, {name} ☃",
        "zero": "count=0",
        "blankArg": "[]",
        "nullArg": "null end",
    }

    tested = sfn.test_state(definition=json.dumps(_STATE), input=payload, inspectionLevel="DEBUG")
    assert tested["status"] == "SUCCEEDED", (
        f"TestState ended {tested['status']!r}: error={tested.get('error')!r} "
        f"cause={tested.get('cause')!r}"
    )
    from_test = json.loads(tested["output"])
    assert from_test == expected, f"TestState rendered {from_test!r}, expected {expected!r}"
    params = json.loads(tested["inspectionData"]["afterParameters"])
    assert params == expected, f"TestState afterParameters was {params!r}, expected {expected!r}"

    ran = sfn.start_sync_execution(stateMachineArn=machine, input=payload)
    assert ran["status"] == "SUCCEEDED", (
        f"the execution ended {ran['status']!r}: error={ran.get('error')!r} "
        f"cause={ran.get('cause')!r}"
    )
    from_run = json.loads(ran["output"])
    assert from_run == from_test, (
        f"the execution rendered {from_run!r}, TestState rendered {from_test!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
