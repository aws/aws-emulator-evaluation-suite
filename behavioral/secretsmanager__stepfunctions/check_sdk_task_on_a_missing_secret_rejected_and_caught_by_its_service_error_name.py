"""sdk-task-on-a-missing-secret-rejected-and-caught-by-its-service-error-name."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-task-on-a-missing-secret-rejected-and-caught-by-its-service-error-name"
GROUP = "sdk-integration"
SERVICES = ["secretsmanager", "stepfunctions"]

_NOT_FOUND_MSG = "Secrets Manager can't find the specified secret."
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
    """One read whose catchers route the not-found error name apart from every other error."""
    def branch(label: str) -> dict:
        return {"Type": "Pass", "Result": label, "ResultPath": "$.branch", "End": True}

    return json.dumps({
        "StartAt": "Fetch",
        "States": {
            "Fetch": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:secretsmanager:getSecretValue",
                "Parameters": {"SecretId.$": "$.secret"},
                "ResultSelector": {"value.$": "$.SecretString"},
                "ResultPath": "$.read",
                "Catch": [
                    {"ErrorEquals": ["SecretsManager.ResourceNotFoundException"],
                     "ResultPath": "$.caught", "Next": "Missing"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.caught", "Next": "Other"},
                ],
                "Next": "Present",
            },
            "Present": branch("present"),
            "Missing": branch("missing"),
            "Other": branch("other"),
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


def _execute(sfn, machine: str, secret: str) -> dict:
    out = sfn.start_sync_execution(stateMachineArn=machine, input=json.dumps({"secret": secret}))
    assert out["status"] == "SUCCEEDED", (
        f"every branch ends in success, yet the execution ended {out['status']!r}: "
        f"error={out.get('error')!r}")
    return json.loads(out["output"])


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A workflow's GetSecretValue task on a missing secret fails with the error name
    SecretsManager.ResourceNotFoundException, which a catcher naming it handles; once the secret
    exists the identical execution reads its value.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/supported-services-awssdk.html
    """
    sm = ctx.client("secretsmanager")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-smcatch-")
    present_name = f"{base}-present"
    absent_name = f"{base}-absent"
    tag = [{"Key": "sim2real", "Value": CHECK}]

    present_arn = sm.create_secret(Name=present_name, SecretString="control-value", Tags=tag)["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=present_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=base, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))
    scope = f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:{base}-*"
    iam.put_role_policy(RoleName=base, PolicyName="read-own-secrets", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": scope}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=base, PolicyName="read-own-secrets"),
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

    # Positive control: the existing secret takes the success path once the grant has propagated.
    control = {}
    for attempt in range(8):
        control = _execute(sfn, machine, present_name)
        if control["branch"] == "present":
            break
        time.sleep(min(2 ** attempt, 10))  # IAM propagation exposes nothing to poll
    assert control["branch"] == "present", (
        f"the existing secret took branch {control['branch']!r}: {control.get('caught')!r}")
    assert control["read"]["value"] == "control-value", (
        f"the task read {control['read']['value']!r}, expected 'control-value'")

    direct = _refusal(lambda: sm.get_secret_value(SecretId=absent_name))
    assert direct == ("ResourceNotFoundException", _NOT_FOUND_MSG), (
        f"a direct read of the missing secret answered {direct!r}")

    missed = _execute(sfn, machine, absent_name)
    assert missed["branch"] == "missing", (
        f"the missing secret took branch {missed['branch']!r} with {missed.get('caught')!r}; "
        "expected the catcher naming SecretsManager.ResourceNotFoundException")
    assert missed["caught"]["Error"] == "SecretsManager.ResourceNotFoundException", (
        f"the caught error name was {missed['caught']['Error']!r}")
    cause = missed["caught"]["Cause"]
    assert cause.split(" (Service:")[0] == _NOT_FOUND_MSG, (
        f"the caught cause does not lead with the service message: {cause!r}")
    assert "read" not in missed, f"the failed task still wrote a result: {missed['read']!r}"

    absent_arn = sm.create_secret(Name=absent_name, SecretString="restored-value", Tags=tag)["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=absent_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))
    healed: dict = {}
    for attempt in range(10):  # a new secret reaches every reader eventually, not at once
        healed = _execute(sfn, machine, absent_name)
        if healed["branch"] == "present":
            break
        time.sleep(min(2 ** attempt, 10))
    assert healed["branch"] == "present", (
        f"after creating the secret the same input took branch {healed['branch']!r}: "
        f"{healed.get('caught')!r}")
    assert healed["read"]["value"] == "restored-value", (
        f"the task read {healed['read']['value']!r}, expected 'restored-value'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
