"""update-payment-manager-adds-customer-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-payment-manager-adds-customer-key"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_AGENTCORE_PRINCIPAL = "bedrock-agentcore.amazonaws.com"


def _alnum_name(ctx, prefix: str) -> str:
    """A unique payment-manager name: letters and digits only, at most 48 characters."""
    return "".join(ch for ch in ctx.unique_name(prefix) if ch.isalnum())[:48]


def _gone_or_raise(undo, *absent_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent_codes:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float = 180.0):
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {seen!r}")
        time.sleep(2)


def _remove_manager(acc, manager_id: str) -> None:
    """Delete the manager and return only once a read no longer finds it."""
    try:
        acc.delete_payment_manager(paymentManagerId=manager_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        try:
            acc.get_payment_manager(paymentManagerId=manager_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("payment manager still readable 150s after its delete")


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-pmkey")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": _AGENTCORE_PRINCIPAL},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_or_raise(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"],
            "Resource": f"arn:aws:kms:{ctx.region}:{ctx.account}:key/*",
        }, {
            "Effect": "Allow",
            "Action": "bedrock-agentcore:*",
            "Resource": f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="key-use", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_gone_or_raise(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="key-use"), "NoSuchEntity"))
    return arn


def _create_when_role_usable(acc, **request):
    """The service checks the new role's access at create; IAM propagation refuses it briefly."""
    for attempt in range(8):
        try:
            return acc.create_payment_manager(**request)
        except ClientError as exc:
            error = exc.response["Error"]
            propagating = error["Code"] == "AccessDeniedException" or (
                error["Code"] == "ValidationException"
                and error.get("Message", "").startswith("The roleArn does not have kms:")
            )
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _listed(acc, manager_id: str):
    for page in acc.get_paginator("list_payment_managers").paginate():
        for summary in page["paymentManagers"]:
            if summary["paymentManagerId"] == manager_id:
                return summary
    return None


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdatePaymentManager adds a customer key to a manager created without one; Get and List
    then report that key, and a later update to the manager is still applied.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-encryption.html
    """
    acc = ctx.client("bedrock-agentcore-control")
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    role_arn = _execution_role(ctx, iam)

    key = kms.create_key(
        Description="sim2real payment manager key",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(_gone_or_raise(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7), "NotFoundException"))

    name = _alnum_name(ctx, "sim2realpmkey")
    created = _create_when_role_usable(
        acc,
        name=name,
        description="written before the key",
        authorizerType="AWS_IAM",
        roleArn=role_arn,
        tags={"sim2real": CHECK},
    )
    manager_id = created["paymentManagerId"]
    ctx.on_cleanup(lambda: _remove_manager(acc, manager_id))
    assert "kmsKeyArn" not in created, f"a manager created without a key reported {created['kmsKeyArn']!r}"

    _wait_for(lambda: acc.get_payment_manager(paymentManagerId=manager_id),
              lambda r: r["status"] == "READY", "READY after create")

    updated = acc.update_payment_manager(paymentManagerId=manager_id, kmsKeyArn=key_arn)
    assert updated["kmsKeyArn"] == key_arn, (
        f"UpdatePaymentManager echoed kmsKeyArn={updated.get('kmsKeyArn')!r}, expected the new key"
    )
    _wait_for(lambda: acc.get_payment_manager(paymentManagerId=manager_id),
              lambda r: r["status"] == "READY", "READY after adding the key")

    after_key = "written after the key"
    acc.update_payment_manager(paymentManagerId=manager_id, description=after_key)
    got = _wait_for(lambda: acc.get_payment_manager(paymentManagerId=manager_id),
                    lambda r: r["status"] == "READY" and r.get("description") == after_key,
                    "the post-key description")
    assert got["kmsKeyArn"] == key_arn, f"GetPaymentManager reported kmsKeyArn={got.get('kmsKeyArn')!r}"
    assert got["name"] == name, f"GetPaymentManager returned name {got['name']!r}, expected {name!r}"

    summary = _wait_for(lambda: _listed(acc, manager_id),
                        lambda s: s is not None and s.get("description") == after_key,
                        "the manager listed with its post-key description")
    assert summary["name"] == name, f"ListPaymentManagers returned name {summary['name']!r}"
    assert summary.get("kmsKeyArn") == key_arn, (
        f"ListPaymentManagers reported kmsKeyArn={summary.get('kmsKeyArn')!r}, expected the added key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
