"""sdk-task-read-of-a-secret-marked-for-deletion-rejected-until-restored."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-task-read-of-a-secret-marked-for-deletion-rejected-until-restored"
GROUP = "sdk-integration"
SERVICES = ["secretsmanager", "stepfunctions"]

_MARKED_MSG = ("You can't perform this operation on the secret because it was marked for "
               "deletion.")
# A deleted state machine stays DELETING for a minute or more before it stops describing.
_GONE_WAIT_S = 420


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _definition() -> str:
    """A read whose catcher for the invalid-request name records the error; others fall through."""
    return json.dumps({
        "StartAt": "Lookup",
        "States": {
            "Lookup": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:secretsmanager:getSecretValue",
                "Parameters": {"SecretId.$": "$.secret"},
                "ResultSelector": {"value.$": "$.SecretString"},
                "ResultPath": "$.read",
                "Catch": [{"ErrorEquals": ["SecretsManager.InvalidRequestException"],
                           "ResultPath": "$.caught", "Next": "Unavailable"}],
                "End": True,
            },
            "Unavailable": {"Type": "Pass", "End": True},
        },
    })


def _delete_machine(sfn, arn: str) -> None:
    """Delete the state machine and poll until it no longer describes, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _GONE_WAIT_S
    pause = 2.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still described {_GONE_WAIT_S} s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _execute(sfn, machine: str, secret_arn: str) -> dict:
    out = sfn.start_sync_execution(
        stateMachineArn=machine, input=json.dumps({"secret": secret_arn}))
    if out["status"] != "SUCCEEDED":
        return {"status": out["status"], "error": out.get("error"), "cause": out.get("cause")}
    return json.loads(out["output"])


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """While a secret is scheduled for deletion a workflow's read of it fails with the error name
    SecretsManager.InvalidRequestException, and after RestoreSecret the identical execution
    reads the value again.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DeleteSecret.html
    """
    sm = ctx.client("secretsmanager")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-smpend-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    secret_arn = sm.create_secret(Name=base, SecretString="kept-value", Tags=tag)["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=base, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))
    iam.put_role_policy(RoleName=base, PolicyName="read-one-secret", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
            "Resource": secret_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=base, PolicyName="read-one-secret"),
        "NoSuchEntity"))

    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=base, definition=_definition(), roleArn=role_arn, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # IAM propagation exposes nothing to poll
    ctx.on_cleanup(_teardown(lambda m=machine: _delete_machine(sfn, m), "StateMachineDoesNotExist"))

    control: dict = {}
    for attempt in range(10):
        control = _execute(sfn, machine, secret_arn)
        if "read" in control:
            break
        time.sleep(min(2 ** attempt, 10))  # IAM propagation exposes nothing to poll
    assert control.get("read", {}).get("value") == "kept-value", (
        f"the live secret was not read by the workflow: {control!r}")

    scheduled = sm.delete_secret(SecretId=secret_arn, RecoveryWindowInDays=7)
    assert "DeletionDate" in scheduled, f"DeleteSecret returned no DeletionDate: {scheduled!r}"
    direct = _refusal(lambda: sm.get_secret_value(SecretId=secret_arn))
    assert direct == ("InvalidRequestException", _MARKED_MSG), (
        f"a direct read of the scheduled secret answered {direct!r}")

    refused: dict = {}
    for attempt in range(10):  # the schedule reaches every reader eventually, not at once
        refused = _execute(sfn, machine, secret_arn)
        if "caught" in refused:
            break
        time.sleep(min(2 ** attempt, 10))
    caught = refused.get("caught", {})
    assert caught.get("Error") == "SecretsManager.InvalidRequestException", (
        f"the scheduled secret's read was not caught by its error name: {refused!r}")
    assert caught["Cause"].split(" (Service:")[0] == _MARKED_MSG, (
        f"the caught cause does not lead with the service message: {caught['Cause']!r}")
    assert "read" not in refused, f"the scheduled secret was still read: {refused['read']!r}"

    sm.restore_secret(SecretId=secret_arn)
    meta = sm.describe_secret(SecretId=secret_arn)
    assert "DeletedDate" not in meta, f"the restored secret still carries {meta['DeletedDate']!r}"
    healed: dict = {}
    for attempt in range(10):  # the restore reaches every reader eventually, not at once
        healed = _execute(sfn, machine, secret_arn)
        if "read" in healed:
            break
        time.sleep(min(2 ** attempt, 10))
    assert healed.get("read", {}).get("value") == "kept-value", (
        f"after RestoreSecret the identical execution did not read the value: {healed!r}")
    assert "caught" not in healed, f"the restored read was still caught: {healed['caught']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
