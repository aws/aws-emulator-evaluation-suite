"""update-payment-manager-cmk-denied-via-service-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-payment-manager-cmk-denied-via-service-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_TERMINAL_FAILURES = {"CREATE_FAILED", "UPDATE_FAILED", "DELETE_FAILED"}



@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Adding a key the caller may not use through the service is refused at update time and
    leaves the manager unencrypted; once the key policy allows it, the identical update applies.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-encryption.html
    """
    kms = ctx.client("kms")
    pay = ctx.client("bedrock-agentcore-control")

    key_arn = _own_key(ctx, kms)
    partition = key_arn.split(":")[1]
    admin = {
        "Sid": "AccountAdministers",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "kms:*",
        "Resource": "*",
    }
    deny_via_service = {
        "Sid": "NoUseThroughAgentCore",
        "Effect": "Deny",
        "Principal": "*",
        "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
        "Resource": "*",
        "Condition": {"StringEquals": {"kms:ViaService": f"bedrock-agentcore.{ctx.region}.amazonaws.com"}},
    }
    kms.put_key_policy(KeyId=key_arn, PolicyName="default", Policy=json.dumps(
        {"Version": "2012-10-17", "Statement": [admin, deny_via_service]}
    ))
    role_arn = _execution_role(ctx, [key_arn])

    name = "".join(c for c in ctx.unique_name("sim2realxsvcpm") if c.isalnum())[:48]
    made = _first_use(lambda: pay.create_payment_manager(
        name=name, authorizerType="AWS_IAM", roleArn=role_arn, tags={"sim2real": CHECK}
    ))
    manager_id = made["paymentManagerId"]
    ctx.on_cleanup(lambda mid=manager_id: _delete_manager(pay, mid))
    _until_ready(pay, manager_id)

    note = "encrypted under the check's key"
    refused = _refusal(lambda: pay.update_payment_manager(
        paymentManagerId=manager_id, kmsKeyArn=key_arn, description=note
    ))
    expected = (
        "AccessDeniedException",
        f"Caller does not have required KMS permissions on key: {key_arn} A policy, such as a key "
        "policy, a resource control policy (RCP) or a service control policy (SCP), explicitly "
        "denied access.",
    )
    assert refused == expected, f"update with a denied key answered {refused!r}"

    after = _until_ready(pay, manager_id)
    assert "kmsKeyArn" not in after, f"the refused update still set kmsKeyArn={after.get('kmsKeyArn')!r}"
    assert after.get("description") is None, (
        f"the refused update still wrote description={after.get('description')!r}"
    )

    kms.put_key_policy(KeyId=key_arn, PolicyName="default", Policy=json.dumps(
        {"Version": "2012-10-17", "Statement": [admin]}
    ))
    _until_accepted(lambda: pay.update_payment_manager(
        paymentManagerId=manager_id, kmsKeyArn=key_arn, description=note
    ), refused[0])
    applied = _until_ready(pay, manager_id)
    assert applied.get("kmsKeyArn") == key_arn, (
        f"kmsKeyArn={applied.get('kmsKeyArn')!r} after the key policy allowed it, expected the check's key"
    )
    assert applied.get("description") == note, (
        f"description={applied.get('description')!r}, expected {note!r}"
    )


def _until_accepted(call, refused_code: str):
    """Repeat the identical call while the key policy change propagates."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != refused_code or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    return None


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
