"""test-state-format-numeric-template-fails-like-the-execution-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-format-numeric-template-fails-like-the-execution-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_STATE_NAME = "Render"
_STATE = {
    "Type": "Pass",
    "Parameters": {"line.$": "States.Format($.template, $.who)"},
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


def _assumable_role(ctx) -> str:
    """A permissionless role trusted by Step Functions, enough for a Pass-only machine."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-tsf-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if not re.fullmatch(rf"arn:[^:]+:iam::{re.escape(ctx.account)}:role/{re.escape(name)}", arn):
        raise AssertionError(
            "CreateRole returned an ARN not shaped arn:<partition>:iam::<account>:role/<name sent>"
        )
    return arn


def _drop(sfn, arn: str) -> None:
    """Delete the machine and wait until it leaves ACTIVE, so the role is removed after it."""
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    deadline = time.monotonic() + 60.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
            return
        if status != "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError("state machine still ACTIVE 60s after its delete")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str) -> str:
    """An EXPRESS machine of the one state; AccessDenied while the role propagates is retried."""
    body = json.dumps({"StartAt": _STATE_NAME, "States": {_STATE_NAME: _STATE}})
    name = ctx.unique_name("sim2real-tsf-sm-")
    wait = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=body, roleArn=role_arn, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(wait)
            wait = min(wait * 2, 8.0)
            continue
        ctx.on_cleanup(lambda a=arn: _drop(sfn, a))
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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """TestState fails States.Format whose template resolves to a number with States.Runtime and
    the execution's cause minus its state prefix, and renders a string template as executions do.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/test-state-isolation.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _machine(ctx, sfn, _assumable_role(ctx))
    state_text = json.dumps(_STATE)
    who = ctx.unique_name("guest-")

    ok_input = json.dumps({"template": "welcome, {}!", "who": who})
    rendered = sfn.test_state(definition=state_text, input=ok_input, inspectionLevel="DEBUG")
    assert rendered["status"] == "SUCCEEDED", (
        f"TestState on a string template ended {rendered['status']!r}: "
        f"error={rendered.get('error')!r} cause={rendered.get('cause')!r}"
    )
    expected = {"line": f"welcome, {who}!"}
    assert json.loads(rendered["output"]) == expected, (
        f"TestState rendered {rendered['output']!r}, expected {expected!r}"
    )
    params = json.loads(rendered["inspectionData"]["afterParameters"])
    assert params == expected, f"TestState afterParameters was {params!r}, expected {expected!r}"

    executed = sfn.start_sync_execution(stateMachineArn=machine, input=ok_input)
    assert executed["status"] == "SUCCEEDED", (
        f"the execution on a string template ended {executed['status']!r}: "
        f"error={executed.get('error')!r} cause={executed.get('cause')!r}"
    )
    assert json.loads(executed["output"]) == expected, (
        f"the execution rendered {executed['output']!r}, expected {expected!r}"
    )

    numeric_input = json.dumps({"template": 7, "who": who})
    detail = (
        "There was an error while evaluating the intrinsic function: "
        "States.Format($.template, $.who). Invalid arguments in States.Format: "
        "number of arguments do not match the occurrences of {}."
    )
    refused = sfn.test_state(definition=state_text, input=numeric_input)
    got = (refused["status"], refused.get("error"), refused.get("cause"))
    assert got == ("FAILED", "States.Runtime", detail), (
        f"TestState on a numeric template gave {got!r}, expected "
        f"{('FAILED', 'States.Runtime', detail)!r}"
    )
    assert refused.get("output") is None, (
        f"the refused TestState produced output {refused.get('output')!r}"
    )

    failed = sfn.start_sync_execution(stateMachineArn=machine, input=numeric_input)
    want = (
        "FAILED",
        "States.Runtime",
        f"An error occurred while executing the state '{_STATE_NAME}' "
        f"(entered at the event id #2). {detail}",
    )
    got = (failed["status"], failed.get("error"), failed.get("cause"))
    assert got == want, f"the execution on a numeric template gave {got!r}, expected {want!r}"
    assert failed.get("output") is None, (
        f"the failed execution produced output {failed.get('output')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
