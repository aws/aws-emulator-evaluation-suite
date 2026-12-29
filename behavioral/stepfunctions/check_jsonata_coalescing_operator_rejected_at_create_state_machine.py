"""jsonata-coalescing-operator-rejected-at-create-state-machine."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-coalescing-operator-rejected-at-create-state-machine"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

_STATE = "PickLabel"
# JSONata 2.0 has the conditional operator; the "??" default operator arrived only after it.
_CONDITIONAL = "$exists($states.input.label) ? $states.input.label : 'unlabelled'"
_COALESCING = "$states.input.label ?? 'unlabelled'"


def _definition(expr: str) -> str:
    return json.dumps({
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Pass", "Output": "{% " + expr + " %}", "End": True}},
    })


def _machine_arn_pattern(ctx, name: str) -> str:
    """The full shape of this account's state machine ARN for ``name`` in the run's Region."""
    return (rf"arn:([^:]+):states:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
            rf":stateMachine:{re.escape(name)}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn()`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_role_once_machines_gone(iam, sfn, role_name: str, machines: list) -> None:
    """Delete the role only after every state machine using it reads as gone."""
    # A deleted state machine stays readable, DELETING, for a while after the call returns.
    deadline = time.monotonic() + 240
    pending = list(machines)
    while pending:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
                continue
            still.append(arn)
        pending = still
        if not pending:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(pending)} state machine(s) still readable 240 s after DeleteStateMachine;"
                " the role is kept"
            )
        time.sleep(2)
    iam.delete_role(RoleName=role_name)


def _create(sfn, name: str, definition: str, role_arn: str) -> str:
    delay = 1.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=definition,
                roleArn=role_arn,
                type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # A role created moments ago is refused until IAM lets states.amazonaws.com assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable: the create loop returns or raises")


def _label(sfn, arn: str, payload: dict):
    resp = sfn.start_sync_execution(stateMachineArn=arn, input=json.dumps(payload))
    assert resp["status"] == "SUCCEEDED", (
        f"execution on {payload!r} ended {resp['status']!r}: {resp.get('error')!r} "
        f"{resp.get('cause')!r}"
    )
    return json.loads(resp["output"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStateMachine refuses a JSONata expression using the "??" operator with
    InvalidDefinition and creates nothing, while the same default written with "? :" is accepted.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-sfn-coal-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(_teardown(
        lambda n=role_name, m=machines: _delete_role_once_machines_gone(iam, sfn, n, m),
        "NoSuchEntity",
    ))
    if not re.fullmatch(rf"arn:[^:]+:iam::{re.escape(ctx.account)}:role/{re.escape(role_name)}",
                        role_arn):
        raise AssertionError(f"CreateRole returned {role_arn!r}, not this account's role ARN")

    control_name = ctx.unique_name("sim2real-behav-sfn-coal-ok-")
    control_arn = _create(sfn, control_name, _definition(_CONDITIONAL), role_arn)
    ctx.on_cleanup(_teardown(lambda a=control_arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    machines.append(control_arn)
    shape = re.fullmatch(_machine_arn_pattern(ctx, control_name), control_arn)
    if not shape:
        raise AssertionError(f"CreateStateMachine returned {control_arn!r}, not the ARN of the"
                             f" control {control_name!r}")
    assert _label(sfn, control_arn, {}) == "unlabelled", "the conditional default did not apply"
    assert _label(sfn, control_arn, {"label": "blue"}) == "blue", "the present label was not kept"

    refused_name = ctx.unique_name("sim2real-behav-sfn-coal-no-")
    refused_arn = (f"arn:{shape.group(1)}:states:{ctx.region}:{ctx.account}"
                   f":stateMachine:{refused_name}")
    # Registered before the call, so an unexpected acceptance still leaves nothing behind.
    ctx.on_cleanup(_teardown(lambda a=refused_arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    machines.append(refused_arn)
    got = _error(lambda: _create(sfn, refused_name, _definition(_COALESCING), role_arn))
    want = (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'INVALID_JSONATA_EXPRESSION: The symbol \"?\" cannot"
        f" be used as a unary operator at /States/{_STATE}/Output'",
    )
    assert got == want, f"CreateStateMachine with '??' answered {got!r}, expected {want!r}"

    absent = _error(lambda: sfn.describe_state_machine(stateMachineArn=refused_arn))
    want_absent = ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{refused_arn}'")
    assert absent == want_absent, (
        f"the refused state machine reads back as {absent!r}, expected {want_absent!r}"
    )

    fixed_arn = _create(sfn, refused_name, _definition(_CONDITIONAL), role_arn)
    assert fixed_arn == refused_arn, f"the corrected create returned {fixed_arn!r}"
    assert _label(sfn, fixed_arn, {}) == "unlabelled", "the corrected machine did not default"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
