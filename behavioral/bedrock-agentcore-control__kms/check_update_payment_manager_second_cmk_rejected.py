"""update-payment-manager-second-cmk-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-payment-manager-second-cmk-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_TERMINAL_FAILURES = {"CREATE_FAILED", "UPDATE_FAILED", "DELETE_FAILED"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A manager's customer managed key stays with it: an update naming a second key is refused,
    the first key stays in force, and an update that keeps the key still applies.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-encryption.html
    """
    kms = ctx.client("kms")
    pay = ctx.client("bedrock-agentcore-control")

    first_key = _own_key(ctx, kms)
    second_key = _own_key(ctx, kms)
    role_arn = _execution_role(ctx, [first_key, second_key])

    name = "".join(c for c in ctx.unique_name("sim2realxsvcpm") if c.isalnum())[:48]
    made = _first_use(lambda: pay.create_payment_manager(
        name=name, authorizerType="AWS_IAM", roleArn=role_arn, tags={"sim2real": CHECK},
        kmsKeyArn=first_key,
    ))
    manager_id = made["paymentManagerId"]
    ctx.on_cleanup(lambda mid=manager_id: _delete_manager(pay, mid))
    before = _until_ready(pay, manager_id)
    assert before.get("kmsKeyArn") == first_key, (
        f"GetPaymentManager kmsKeyArn={before.get('kmsKeyArn')!r}, expected the key it was created with"
    )

    refused = _refusal(lambda: pay.update_payment_manager(
        paymentManagerId=manager_id, kmsKeyArn=second_key, description="moved to another key"
    ))
    expected = (
        "ValidationException",
        "Changing kmsKeyArn is not supported. Once a KMS key is configured on a payment manager, "
        "it cannot be changed. To use a different key, delete and recreate the payment manager.",
    )
    assert refused == expected, f"update naming a second key answered {refused!r}"

    after = _until_ready(pay, manager_id)
    assert after.get("kmsKeyArn") == first_key, (
        f"kmsKeyArn={after.get('kmsKeyArn')!r} after the refused update, expected the original key"
    )
    assert after.get("description") is None, (
        f"the refused update still wrote description={after.get('description')!r}"
    )

    note = "same key, new description"
    pay.update_payment_manager(paymentManagerId=manager_id, kmsKeyArn=first_key, description=note)
    kept = _until_ready(pay, manager_id)
    assert kept.get("description") == note, f"description={kept.get('description')!r}, expected {note!r}"
    assert kept.get("kmsKeyArn") == first_key, f"kmsKeyArn={kept.get('kmsKeyArn')!r}, expected the original key"


def _refusal(call):
    """(code, message) of the refused call; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {answer!r}")


def _own_key(ctx, kms) -> str:
    made = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-pm-key"),
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )
    key_arn = made["KeyMetadata"]["Arn"]
    # Registered before the manager exists, so it runs after the manager is gone.
    ctx.on_cleanup(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    return key_arn


def _execution_role(ctx, key_arns: list) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-pmrole")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: iam.delete_role(RoleName=r))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"],
                "Resource": key_arns,
            },
            {
                # The manager provisions, tags and removes its own workload identity through this role.
                "Effect": "Allow",
                "Action": [
                    "bedrock-agentcore:CreateWorkloadIdentity",
                    "bedrock-agentcore:GetWorkloadIdentity",
                    "bedrock-agentcore:DeleteWorkloadIdentity",
                    "bedrock-agentcore:TagResource",
                ],
                "Resource": "*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="manager-key-use", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(lambda r=role: _drop_role_policy(iam, r, "manager-key-use"))
    return arn


def _drop_role_policy(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _first_use(call):
    """Retry the first call that uses the new role while IAM propagates it."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "AccessDeniedException" or (
                err["Code"] == "ValidationException" and "roleArn does not have" in err.get("Message", "")
            )
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    return None


def _until_ready(pay, manager_id: str, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = pay.get_payment_manager(paymentManagerId=manager_id)
        assert got["status"] not in _TERMINAL_FAILURES, f"manager reached status {got['status']!r}"
        if got["status"] == "READY":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"manager not READY after {budget_s}s; status={got['status']!r}")
        time.sleep(2)


def _delete_manager(pay, manager_id: str, budget_s: float = 240.0) -> None:
    try:
        pay.delete_payment_manager(paymentManagerId=manager_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            pay.get_payment_manager(paymentManagerId=manager_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"manager still readable {budget_s}s after its delete")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
