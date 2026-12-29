"""test-state-string-to-json-object-argument-fails-like-the-execution-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-string-to-json-object-argument-fails-like-the-execution-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_STATE_NAME = "Decode"
_STATE = {
    "Type": "Pass",
    "Parameters": {"parsed.$": "States.StringToJson($.payload)"},
    "End": True,
}
_ASSUME_BY_STATES = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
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


def _states_role(ctx) -> str:
    """A role Step Functions may assume; a Pass-only machine needs no permissions on it."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-tsj-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_STATES),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if not re.fullmatch(rf"arn:[^:]+:iam::{re.escape(ctx.account)}:role/{re.escape(name)}", arn):
        raise AssertionError(
            "CreateRole returned an ARN not shaped arn:<partition>:iam::<account>:role/<name sent>"
        )
    return arn


def _retire_machine(sfn, arn: str) -> None:
    """Delete the machine, then read until it is gone or DELETING so its role outlives it."""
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


def _express_machine(ctx, sfn, role_arn: str) -> str:
    """An EXPRESS machine holding only the state under test; a new role is retried while IAM
    propagates it, a bounded number of times."""
    definition = json.dumps({"StartAt": _STATE_NAME, "States": {_STATE_NAME: _STATE}})
    name = ctx.unique_name("sim2real-tsj-sm-")
    pause = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
            continue
        ctx.on_cleanup(lambda a=arn: _retire_machine(sfn, a))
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
    """TestState fails States.StringToJson given an object with States.Runtime and the execution's
    cause minus its state prefix, and decodes JSON text to the output a real execution returns.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/test-state-isolation.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _express_machine(ctx, sfn, _states_role(ctx))
    state_text = json.dumps(_STATE)

    document = {"order": ctx.unique_name("o-"), "qty": 3, "lines": ["a", "b"], "gift": False}
    good_input = json.dumps({"payload": json.dumps(document)})

    tested = sfn.test_state(definition=state_text, input=good_input, inspectionLevel="DEBUG")
    assert tested["status"] == "SUCCEEDED", (
        f"TestState on JSON text ended {tested['status']!r}: error={tested.get('error')!r} "
        f"cause={tested.get('cause')!r}"
    )
    assert json.loads(tested["output"]) == {"parsed": document}, (
        f"TestState decoded the text to {tested['output']!r}, expected {{'parsed': {document!r}}}"
    )
    after = json.loads(tested["inspectionData"]["afterParameters"])
    assert after == {"parsed": document}, (
        f"TestState afterParameters was {after!r}, expected {{'parsed': {document!r}}}"
    )

    ran = sfn.start_sync_execution(stateMachineArn=machine, input=good_input)
    assert ran["status"] == "SUCCEEDED", (
        f"the execution on JSON text ended {ran['status']!r}: error={ran.get('error')!r} "
        f"cause={ran.get('cause')!r}"
    )
    assert json.loads(ran["output"]) == json.loads(tested["output"]), (
        f"the execution returned {ran['output']!r}, TestState returned {tested['output']!r}"
    )

    bad_input = json.dumps({"payload": document})
    detail = (
        "There was an error while evaluating the intrinsic function: "
        "States.StringToJson($.payload). Invalid arguments in States.StringToJson"
    )
    refused = sfn.test_state(definition=state_text, input=bad_input)
    got = (refused["status"], refused.get("error"), refused.get("cause"))
    assert got == ("FAILED", "States.Runtime", detail), (
        f"TestState on an object argument gave {got!r}, expected "
        f"{('FAILED', 'States.Runtime', detail)!r}"
    )
    assert refused.get("output") is None, (
        f"the refused TestState produced output {refused.get('output')!r}"
    )

    failed = sfn.start_sync_execution(stateMachineArn=machine, input=bad_input)
    want = (
        "FAILED",
        "States.Runtime",
        f"An error occurred while executing the state '{_STATE_NAME}' "
        f"(entered at the event id #2). {detail}",
    )
    got = (failed["status"], failed.get("error"), failed.get("cause"))
    assert got == want, f"the execution on an object argument gave {got!r}, expected {want!r}"
    assert failed.get("output") is None, (
        f"the failed execution produced output {failed.get('output')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
