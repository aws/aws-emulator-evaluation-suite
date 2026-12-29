"""delete-state-machine-takes-its-versions-and-aliases-with-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-state-machine-takes-its-versions-and-aliases-with-it"
GROUP = "versioning"
SERVICES = ["stepfunctions"]

# a STANDARD machine can stay DELETING for minutes before it stops describing
_DELETE_WAIT_S = 360.0

_FLOW = json.dumps({"StartAt": "Hold", "States": {"Hold": {"Type": "Pass", "End": True}}})


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deny(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an accepted call fails the check."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got {value!r}")


def _limit(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 45.0)))


def _wait_refused(ctx, fn, code: str, what: str) -> str:
    """Poll ``fn`` until it is refused with ``code``; return that refusal's message."""
    stop = _limit(ctx, _DELETE_WAIT_S)
    while True:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return exc.response["Error"].get("Message", "")
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still answered after its state machine was deleted")
        time.sleep(2)


def _erase(ctx, sfn, arn: str) -> None:
    sfn.delete_state_machine(stateMachineArn=arn)
    _wait_refused(ctx, lambda: sfn.describe_state_machine(stateMachineArn=arn),
                  "StateMachineDoesNotExist", "the machine")


def _machine(ctx, sfn, role_arn: str) -> tuple[str, str, str]:
    """A published machine with alias ``live`` on version 1: (machine, version, alias) ARNs."""
    name = ctx.unique_name("sim2real-sfndel-")[:80]
    for attempt in range(8):
        try:
            made = sfn.create_state_machine(
                name=name, definition=_FLOW, roleArn=role_arn, publish=True,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            # the service principal cannot assume a brand-new role until IAM propagates it
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    sm_arn = made["stateMachineArn"]
    ctx.on_cleanup(lambda arn=sm_arn: _erase(ctx, sfn, arn), holds_earlier=True)
    version = made["stateMachineVersionArn"]
    alias = sfn.create_state_machine_alias(
        name="live", routingConfiguration=[{"stateMachineVersionArn": version, "weight": 100}],
    )["stateMachineAliasArn"]
    ctx.on_cleanup(_teardown(
        lambda a=alias: sfn.delete_state_machine_alias(stateMachineAliasArn=a), "ResourceNotFound"
    ))
    return sm_arn, version, alias


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteStateMachine also deletes the machine's versions and aliases: once it is gone, its
    version ARN and alias ARN are refused, while another machine's version and alias remain.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_DeleteStateMachine.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role_name = ctx.unique_name("sim2real-sfndel-")[:64]
    principal = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(principal),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    doomed, doomed_version, doomed_alias = _machine(ctx, sfn, role_arn)
    _, kept_version, kept_alias = _machine(ctx, sfn, role_arn)
    before = sfn.describe_state_machine_alias(stateMachineAliasArn=doomed_alias)
    assert before["routingConfiguration"][0]["stateMachineVersionArn"] == doomed_version, (
        f"alias routed to {before['routingConfiguration']!r} before the delete"
    )

    sfn.delete_state_machine(stateMachineArn=doomed)
    _wait_refused(ctx, lambda: sfn.describe_state_machine(stateMachineArn=doomed),
                  "StateMachineDoesNotExist", "the deleted machine")

    message = _wait_refused(
        ctx, lambda: sfn.describe_state_machine(stateMachineArn=doomed_version),
        "StateMachineDoesNotExist", "its version",
    )
    assert message == f"State Machine Version Does Not Exist: '{doomed_version}'", (
        f"version read after the delete said {message!r}"
    )
    message = _wait_refused(
        ctx, lambda: sfn.describe_state_machine_alias(stateMachineAliasArn=doomed_alias),
        "ResourceNotFound", "its alias",
    )
    assert message == f"Resource not found: '{doomed_alias}'", (
        f"alias read after the delete said {message!r}"
    )
    code, message = _deny(lambda: sfn.start_execution(stateMachineArn=doomed_alias, input="{}"))
    assert code == "StateMachineDoesNotExist", f"start through the deleted alias gave {code!r}"
    # the refusal names the unqualified machine the alias belonged to
    assert message == f"State Machine Does Not Exist: '{doomed}'", (
        f"start through the deleted alias said {message!r}"
    )

    other = sfn.describe_state_machine_alias(stateMachineAliasArn=kept_alias)
    assert other["routingConfiguration"][0]["stateMachineVersionArn"] == kept_version, (
        f"the other machine's alias now routes to {other['routingConfiguration']!r}"
    )
    still = sfn.describe_state_machine(stateMachineArn=kept_version)
    assert still["stateMachineArn"] == kept_version and still["status"] == "ACTIVE", (
        f"the other machine's version described as {still.get('stateMachineArn')!r} "
        f"in status {still.get('status')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
