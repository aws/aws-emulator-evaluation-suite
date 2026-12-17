"""update-payment-manager-adds-cmk-fields-stay-readable."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-payment-manager-adds-cmk-fields-stay-readable"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_TERMINAL_FAILURES = {"CREATE_FAILED", "UPDATE_FAILED", "DELETE_FAILED"}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A manager made without a key takes a customer managed key on update: Get reports the key,
    and its name and the description written with it read back in clear through Get and List.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-encryption.html
    """
    kms = ctx.client("kms")
    pay = ctx.client("bedrock-agentcore-control")

    key_arn = _own_key(ctx, kms)
    role_arn = _execution_role(ctx, key_arn)

    name = "".join(c for c in ctx.unique_name("sim2realxsvcpm") if c.isalnum())[:48]
    made = _first_use(lambda: pay.create_payment_manager(
        name=name, authorizerType="AWS_IAM", roleArn=role_arn, tags={"sim2real": CHECK}
    ))
    manager_id = made["paymentManagerId"]
    ctx.on_cleanup(lambda mid=manager_id: _delete_manager(pay, mid))
    assert "kmsKeyArn" not in made, f"manager created without a key reported kmsKeyArn={made.get('kmsKeyArn')!r}"
    _until_ready(pay, manager_id)

    note = "payments handled under a customer managed key"
    _first_use(lambda: pay.update_payment_manager(
        paymentManagerId=manager_id, kmsKeyArn=key_arn, description=note
    ))
    got = _until_ready(pay, manager_id)
    assert got.get("kmsKeyArn") == key_arn, (
        f"GetPaymentManager kmsKeyArn={got.get('kmsKeyArn')!r} after the update, expected the check's key"
    )
    assert got["name"] == name, f"GetPaymentManager name={got['name']!r}, expected {name!r}"
    assert got.get("description") == note, (
        f"GetPaymentManager description={got.get('description')!r}, expected {note!r}"
    )

    listed = _listed(pay, manager_id)
    assert listed["name"] == name, f"ListPaymentManagers name={listed['name']!r}, expected {name!r}"
    assert listed.get("description") == note, (
        f"ListPaymentManagers description={listed.get('description')!r}, expected {note!r}"
    )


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


def _execution_role(ctx, key_arn: str) -> str:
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
                "Resource": key_arn,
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


def _listed(pay, manager_id: str) -> dict:
    token = None
    while True:
        page = pay.list_payment_managers(**({"nextToken": token} if token else {}))
        for summary in page["paymentManagers"]:
            if summary["paymentManagerId"] == manager_id:
                return summary
        token = page.get("nextToken")
        if not token:
            raise AssertionError("ListPaymentManagers never listed the check's manager")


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
