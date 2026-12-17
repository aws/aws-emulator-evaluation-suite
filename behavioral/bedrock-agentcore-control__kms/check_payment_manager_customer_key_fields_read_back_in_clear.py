"""payment-manager-customer-key-fields-read-back-in-clear."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "payment-manager-customer-key-fields-read-back-in-clear"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

# PaymentManagerId in the service model: the manager name, a hyphen and ten characters
_MANAGER_ID = re.compile(r"^([0-9a-z][-]?){1,100}-[0-9a-z]{10}$")


def _ignore(codes, fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _admin_policy(ctx) -> str:
    """Key policy that leaves key use to the account's IAM policies."""
    root = f"arn:aws:iam::{ctx.account}:root"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "AccountAdmin", "Effect": "Allow", "Principal": {"AWS": root},
                       "Action": "kms:*", "Resource": "*"}],
    })


def _execution_role(ctx, iam, key_arn: str) -> str:
    """A role the service assumes, allowed only the key operations envelope encryption uses."""
    name = ctx.unique_name()[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "check", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _ignore(("NoSuchEntity",), lambda: iam.delete_role(RoleName=name)))
    iam.put_role_policy(RoleName=name, PolicyName="envelope-keys", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": key_arn,
             "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"]},
            # the manager's workload identity is created and tagged as this role
            {"Effect": "Allow", "Action": "bedrock-agentcore:*",
             "Resource": f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:*"}]}))
    ctx.on_cleanup(lambda: _ignore(("NoSuchEntity",), lambda: iam.delete_role_policy(
        RoleName=name, PolicyName="envelope-keys")))
    return arn


def _drop_manager(ac, manager_id: str) -> None:
    """Delete the manager and read until it is gone, so its key outlives it."""
    _ignore(("ResourceNotFoundException",),
            lambda: ac.delete_payment_manager(paymentManagerId=manager_id))
    deadline = time.monotonic() + 50
    while True:
        try:
            ac.get_payment_manager(paymentManagerId=manager_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("payment manager still readable 50 s after its delete")
        time.sleep(2)


def _await_ready(ac, manager_id: str) -> dict:
    deadline = time.monotonic() + 240
    while True:
        got = ac.get_payment_manager(paymentManagerId=manager_id)
        if got["status"] == "READY":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"payment manager stayed {got['status']!r} for four minutes")
        time.sleep(2)


def _listed(ac, manager_id: str) -> dict:
    kwargs: dict = {}
    while True:
        page = ac.list_payment_managers(**kwargs)
        for row in page["paymentManagers"]:
            if row["paymentManagerId"] == manager_id:
                return row
        if not page.get("nextToken"):
            raise AssertionError("ListPaymentManagers does not list the created manager")
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A payment manager created with a customer key reaches READY; CreatePaymentManager,
    GetPaymentManager and ListPaymentManagers name that key and return the name and description sent.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-encryption.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    ac = ctx.client("bedrock-agentcore-control")

    meta = kms.create_key(
        Description="payment manager customer key",
        KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
        Policy=_admin_policy(ctx),
        Tags=[{"TagKey": "check", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = meta["Arn"]
    ctx.on_cleanup(lambda: _ignore(("NotFoundException",), lambda: kms.schedule_key_deletion(
        KeyId=key_arn, PendingWindowInDays=7)))
    role_arn = _execution_role(ctx, iam, key_arn)

    name = "".join(ch for ch in ctx.unique_name() if ch.isalnum())[:48]
    description = "settles invoices for the reporting agent"
    created = None
    for attempt in range(8):
        try:
            created = ac.create_payment_manager(
                name=name, description=description, authorizerType="AWS_IAM",
                roleArn=role_arn, kmsKeyArn=key_arn, tags={"check": CHECK},
            )
            break
        except ClientError as exc:
            # a new role's policy takes effect eventually; only that refusal is waited out
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 * 2 ** attempt, 20))
    manager_id = created["paymentManagerId"]
    ctx.on_cleanup(lambda: _drop_manager(ac, manager_id))
    assert _MANAGER_ID.match(manager_id) and manager_id.startswith(f"{name.lower()}-"), (
        f"CreatePaymentManager returned a paymentManagerId of {len(manager_id)} characters that is "
        "not the manager name, a hyphen and ten characters"
    )
    assert created.get("kmsKeyArn") == key_arn, (
        f"CreatePaymentManager answered kmsKeyArn {created.get('kmsKeyArn')!r}, expected the key"
    )

    ready = _await_ready(ac, manager_id)
    assert ready.get("kmsKeyArn") == key_arn, (
        f"GetPaymentManager reports kmsKeyArn {ready.get('kmsKeyArn')!r}, expected the key"
    )
    assert (ready["name"], ready.get("description")) == (name, description), (
        f"encrypted fields read back as {(ready['name'], ready.get('description'))!r}"
    )

    row = _listed(ac, manager_id)
    assert (row["name"], row.get("description"), row.get("kmsKeyArn")) == (
        name, description, key_arn
    ), f"ListPaymentManagers shows {(row['name'], row.get('description'), row.get('kmsKeyArn'))!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
