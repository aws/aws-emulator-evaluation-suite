"""update-instance-disabled-customer-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-instance-disabled-customer-key-rejected"
GROUP = "kms-validation"
SERVICES = ["kms", "sso-admin"]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the update was accepted instead of refused: {out!r}")


def _await_status(sso, arn: str, ctx) -> dict:
    """DescribeInstance once the instance reports ACTIVE, within the check's time."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 90)))
    while True:
        got = sso.describe_instance(InstanceArn=arn)
        if got.get("Status") == "ACTIVE":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"instance status stayed {got.get('Status')!r}, never ACTIVE")
        time.sleep(2)


def _create_instance(sso, name: str, check: str, ctx) -> str:
    """CreateInstance, waiting out the service-linked role deletion a prior DeleteInstance starts."""
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(10.0, min(180.0, left - 150)))
    pause = 2.0
    while True:
        try:
            return sso.create_instance(Name=name, Tags=[{"Key": "sim2real", "Value": check}])[
                "InstanceArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            pending = (err.get("Code") == "ConflictException"
                       and "Service-linked role" in err.get("Message", ""))
            if not pending or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _delete_instance(sso, arn: str) -> None:
    """DeleteInstance, then wait until ListInstances no longer names the instance."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45
    while True:
        pages = sso.get_paginator("list_instances").paginate()
        listed = {i["InstanceArn"] for page in pages for i in page["Instances"]}
        if arn not in listed:
            return
        if time.monotonic() > deadline:
            raise AssertionError("instance still listed 45 s after DeleteInstance")
        time.sleep(2)


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key for deletion after 7 days; a key already pending deletion is accepted."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


_INSTANCE_ARN = r"arn:aws:sso:::instance/(sso)?ins-[a-zA-Z0-9-.]{16}"


def _key_arn_pattern(ctx) -> str:
    """A symmetric key ARN in the check's own Region and account."""
    return (rf"arn:aws:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


_ACCOUNT_INSTANCE_REFUSAL = (
    "Configuring a customer managed KMS key for encryption at rest is not supported for account "
    "instances of IAM Identity Center."
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """On an account instance, a disabled customer managed key draws the account-instance refusal
    rather than a key-state error, the same key beside a malformed instance ARN draws the pattern
    refusal instead, and neither the instance nor the key changes.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/userguide/identity-center-customer-managed-keys.html
    """
    kms = ctx.client("kms")
    sso = ctx.client("sso-admin")

    key_arn = kms.create_key(
        Description="sim2real identity center key, disabled before use",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _retire_key(kms, k))
    assert re.fullmatch(_key_arn_pattern(ctx), key_arn), f"CreateKey returned ARN {key_arn!r}"

    # The key encrypts while enabled, so the only thing wrong with it later is its state.
    sealed = kms.encrypt(KeyId=key_arn, Plaintext=b"identity-center-probe")["CiphertextBlob"]
    opened = kms.decrypt(CiphertextBlob=sealed)["Plaintext"]
    assert opened == b"identity-center-probe", f"KMS round trip returned {opened!r}"

    kms.disable_key(KeyId=key_arn)
    deadline = time.monotonic() + 60
    state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
    while state != "Disabled":
        if time.monotonic() > deadline:
            raise AssertionError(f"key state after DisableKey stayed {state!r}, expected 'Disabled'")
        time.sleep(2)
        state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]

    arn = _create_instance(sso, ctx.unique_name("sim2real-kmsdis-"), CHECK, ctx)
    ctx.on_cleanup(lambda a=arn: _delete_instance(sso, a))
    assert re.fullmatch(_INSTANCE_ARN, arn), f"CreateInstance returned ARN {arn!r}"

    before = _await_status(sso, arn, ctx)
    assert "EncryptionConfigurationDetails" not in before, (
        f"a new account instance reports {before.get('EncryptionConfigurationDetails')!r}"
    )

    got = _refusal(lambda: sso.update_instance(
        InstanceArn=arn,
        EncryptionConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
    ))
    assert got == ("ValidationException", _ACCOUNT_INSTANCE_REFUSAL), (
        f"UpdateInstance with a disabled key on an account instance gave {got!r}"
    )

    # The same key with an instance ARN off its pattern is refused by request validation instead.
    malformed = "arn:aws:sso:::instance/not-an-instance-id"
    other = _refusal(lambda: sso.update_instance(
        InstanceArn=malformed,
        EncryptionConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
    ))
    pattern_refusal = (
        "Value of input 'instanceArn' failed to satisfy constraint: Member must satisfy regular "
        "expression pattern: arn:aws(-[a-z]{1,5}){0,3}:sso:::instance/(sso)?ins-[a-zA-Z0-9-.]{16}"
    )
    assert other == ("ValidationException", pattern_refusal), (
        f"UpdateInstance with a malformed instance ARN gave {other!r}"
    )

    after = sso.describe_instance(InstanceArn=arn)
    assert after.get("Status") == "ACTIVE", f"instance status is {after.get('Status')!r} after refusal"
    assert "EncryptionConfigurationDetails" not in after, (
        f"after the refused update the instance reports {after.get('EncryptionConfigurationDetails')!r}"
    )
    assert after.get("Name") == before.get("Name"), (
        f"instance name moved from {before.get('Name')!r} to {after.get('Name')!r}"
    )

    meta = kms.describe_key(KeyId=key_arn)["KeyMetadata"]
    assert meta["KeyState"] == "Disabled", f"key state after the refusal is {meta['KeyState']!r}"
    grants = kms.list_grants(KeyId=key_arn)["Grants"]
    assert grants == [], f"the refused update left {len(grants)} grant(s) on the key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
