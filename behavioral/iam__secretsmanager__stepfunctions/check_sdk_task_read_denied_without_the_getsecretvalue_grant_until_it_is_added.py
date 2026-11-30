"""sdk-task-read-denied-without-the-getsecretvalue-grant-until-it-is-added."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-task-read-denied-without-the-getsecretvalue-grant-until-it-is-added"
GROUP = "permissions"
SERVICES = ["iam", "secretsmanager", "stepfunctions"]

# A deleted state machine stays DELETING for a minute or more before it stops describing.
_GONE_WAIT_S = 420
_POLICY = "workflow-secret-access"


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


def _definition() -> str:
    """Describe the secret, then read it; a failed read is caught so the output records it."""
    return json.dumps({
        "StartAt": "Describe",
        "States": {
            "Describe": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:secretsmanager:describeSecret",
                "Parameters": {"SecretId.$": "$.secret"},
                "ResultSelector": {"name.$": "$.Name"},
                "ResultPath": "$.meta",
                "Next": "Read",
            },
            "Read": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:secretsmanager:getSecretValue",
                "Parameters": {"SecretId.$": "$.secret"},
                "ResultSelector": {"value.$": "$.SecretString"},
                "ResultPath": "$.read",
                "Catch": [{"ErrorEquals": ["States.ALL"], "ResultPath": "$.caught",
                           "Next": "Refused"}],
                "End": True,
            },
            "Refused": {"Type": "Pass", "End": True},
        },
    })


def _grant(iam, role: str, secret_arn: str, actions: list[str]) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": secret_arn}]}))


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


def _run_until(sfn, machine: str, secret_arn: str, done) -> dict:
    """Execute until ``done(output)`` holds, waiting out IAM propagation; the last output if never."""
    last: dict = {}
    for attempt in range(10):
        out = sfn.start_sync_execution(
            stateMachineArn=machine, input=json.dumps({"secret": secret_arn}))
        if out["status"] == "SUCCEEDED":
            last = json.loads(out["output"])
            if done(last):
                return last
        else:
            last = {"status": out["status"], "error": out.get("error"), "cause": out.get("cause")}
        time.sleep(min(2 ** attempt, 10))  # IAM propagation exposes nothing to poll
    return last


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A workflow role granted DescribeSecret but not GetSecretValue describes the secret and is
    refused its value; adding GetSecretValue to the role lets the identical execution read it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/supported-services-awssdk.html
    """
    sm = ctx.client("secretsmanager")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-smdeny-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    secret_arn = sm.create_secret(Name=base, SecretString="guarded-value", Tags=tag)["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=base, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))
    _grant(iam, base, secret_arn, ["secretsmanager:DescribeSecret"])
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=base, PolicyName=_POLICY), "NoSuchEntity"))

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

    denied = _run_until(sfn, machine, secret_arn, lambda o: "meta" in o)
    assert denied.get("meta", {}).get("name") == base, (
        f"the DescribeSecret task, which the role is granted, did not succeed: {denied!r}")
    assert "read" not in denied, f"the read succeeded without a GetSecretValue grant: {denied!r}"
    caught = denied.get("caught", {})
    assert caught.get("Error") == "SecretsManager.SecretsManagerException", (
        f"the refused read reported error {caught.get('Error')!r}")
    principal = f"arn:aws:sts::{ctx.account}:assumed-role/{base}/"
    tail = (f" is not authorized to perform: secretsmanager:GetSecretValue on resource: "
            f"{secret_arn} because no identity-based policy allows the "
            "secretsmanager:GetSecretValue action")
    message = caught.get("Cause", "").split(" (Service:")[0]
    assert message.startswith(f"User: {principal}") and message.endswith(tail), (
        f"the refused read's cause does not name the role session and the missing grant: "
        f"{caught.get('Cause')!r}")

    _grant(iam, base, secret_arn,
           ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue"])
    healed = _run_until(sfn, machine, secret_arn, lambda o: "read" in o)
    assert healed.get("read", {}).get("value") == "guarded-value", (
        f"after granting GetSecretValue the identical execution did not read the value: {healed!r}")
    assert "caught" not in healed, f"the granted read was still caught: {healed['caught']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
