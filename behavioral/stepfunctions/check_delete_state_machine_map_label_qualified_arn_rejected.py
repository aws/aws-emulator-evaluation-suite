"""delete-state-machine-map-label-qualified-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-state-machine-map-label-qualified-arn-rejected"
GROUP = "state-machines"
SERVICES = ["stepfunctions"]

_TAG = [{"key": "sim2real", "value": CHECK}]
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_DEFINITION = json.dumps({
    "StartAt": "Hello",
    "States": {"Hello": {"Type": "Pass", "Result": {"alive": True}, "End": True}},
})
_LABEL = "itemsMapLabel"
_REFUSAL = ("ValidationException", "Labeled State Machine ARNs are not supported for this API")
_NOT_FOUND = "StateMachineDoesNotExist"


def _gone_ok(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already gone."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _execute(sfn, arn: str) -> dict:
    execution = sfn.start_execution(stateMachineArn=arn)["executionArn"]
    deadline = time.monotonic() + 120
    while True:
        desc = sfn.describe_execution(executionArn=execution)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING after 120 s")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteStateMachine refuses an ARN qualified by a Distributed Map label and leaves the machine
    running; the same machine's unqualified ARN is then deleted.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_DeleteStateMachine.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfnlabel-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-sfnlabel-sm-")
    for attempt in range(8):
        try:
            sm_arn = sfn.create_state_machine(name=name, definition=_DEFINITION,
                                              roleArn=role_arn, tags=_TAG)["stateMachineArn"]
            break
        except ClientError as exc:
            # A freshly created role is not yet assumable by the service principal.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(_gone_ok(lambda: sfn.delete_state_machine(stateMachineArn=sm_arn), _NOT_FOUND))

    before = _execute(sfn, sm_arn)
    assert before["status"] == "SUCCEEDED", f"control execution ended {before['status']!r}"

    labelled = f"{sm_arn}/{_LABEL}"
    got = _refusal(lambda: sfn.delete_state_machine(stateMachineArn=labelled))
    assert got == _REFUSAL, f"DeleteStateMachine on a label-qualified ARN answered {got!r}"

    still = sfn.describe_state_machine(stateMachineArn=sm_arn)
    assert still["status"] == "ACTIVE", (
        f"after the refused delete the machine's status is {still.get('status')!r}, not ACTIVE"
    )
    after = _execute(sfn, sm_arn)
    assert after["status"] == "SUCCEEDED", (
        f"after the refused delete an execution ended {after['status']!r}, not SUCCEEDED"
    )

    sfn.delete_state_machine(stateMachineArn=sm_arn)
    deadline = time.monotonic() + 300
    while True:
        # Deletion is asynchronous: the machine may read DELETING before it is gone.
        try:
            status = sfn.describe_state_machine(stateMachineArn=sm_arn).get("status")
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != _NOT_FOUND:
                raise
            message = exc.response["Error"].get("Message", "")
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the unqualified delete left the machine {status!r} after 300 s")
        time.sleep(3)
    assert message == f"State Machine Does Not Exist: '{sm_arn}'", (
        f"describe after the unqualified delete answered {code!r} with message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
