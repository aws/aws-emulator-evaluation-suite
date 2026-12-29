"""create-grant-with-operations-outside-key-usage-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-grant-with-operations-outside-key-usage-rejected"
GROUP = "grants"
SERVICES = ["kms"]

_SYMMETRIC_OPS = (
    "[CreateGrant, RetireGrant, DescribeKey, Decrypt, Encrypt, ReEncryptFrom, ReEncryptTo, "
    "GenerateDataKey, GenerateDataKeyWithoutPlaintext, GenerateDataKeyPair, "
    "GenerateDataKeyPairWithoutPlaintext]"
)
_MAC_OPS = "[CreateGrant, RetireGrant, DescribeKey, GenerateMac, VerifyMac]"
_SIGNING_OPS = "[CreateGrant, RetireGrant, DescribeKey, GetPublicKey, Sign, Verify]"
_KEY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_GRANT_ID = re.compile(r"[0-9a-f]{64}")


def _key(ctx, kms, **kwargs):
    key_id = kms.create_key(
        Description=ctx.unique_name("sim2real-kms-grantops-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        **kwargs,
    )["KeyMetadata"]["KeyId"]

    def schedule():
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise

    ctx.on_cleanup(schedule)
    assert _KEY_ID.fullmatch(key_id), f"CreateKey returned a KeyId not of the UUID form: {key_id!r}"
    return key_id


def _grant_ids(kms, key_id):
    pages = kms.get_paginator("list_grants").paginate(KeyId=key_id)
    return {g["GrantId"]: g["Operations"] for page in pages for g in page["Grants"]}


def _refused_grant(ctx, kms, key_id, grantee, operations):
    """(code, message) of a CreateGrant expected to fail; a grant it makes is revoked, then raises."""
    try:
        made = kms.create_grant(KeyId=key_id, GranteePrincipal=grantee, Operations=operations)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(lambda g=made["GrantId"]: kms.revoke_grant(KeyId=key_id, GrantId=g))
    raise AssertionError(f"CreateGrant {operations!r} on key usage outside it succeeded: {made!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A grant may allow only operations its key supports: CreateGrant naming one outside the key's
    usage is refused, the message lists the valid set, and no grant is left on the key.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/grants.html
    """
    kms = ctx.client("kms")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    found = re.fullmatch(rf"arn:([^:]+):(?:iam|sts)::{ctx.account}:.+", caller)
    assert found, f"GetCallerIdentity returned an ARN outside this account's form: {caller!r}"
    grantee = f"arn:{found.group(1)}:iam::{ctx.account}:root"
    symmetric = _key(ctx, kms)
    mac = _key(ctx, kms, KeySpec="HMAC_256", KeyUsage="GENERATE_VERIFY_MAC")
    signing = _key(ctx, kms, KeySpec="RSA_2048", KeyUsage="SIGN_VERIFY")

    cases = (
        (symmetric, ["Sign"], "Sign", "a symmetric KMS key with key usage ENCRYPT_DECRYPT", _SYMMETRIC_OPS),
        (symmetric, ["Encrypt", "Sign"], "Sign", "a symmetric KMS key with key usage ENCRYPT_DECRYPT", _SYMMETRIC_OPS),
        (mac, ["Encrypt"], "Encrypt", "a symmetric KMS key with key usage GENERATE_VERIFY_MAC", _MAC_OPS),
        (signing, ["Decrypt"], "Decrypt", "an asymmetric KMS key with key usage SIGN_VERIFY", _SIGNING_OPS),
    )
    for key_id, operations, invalid, kind, valid in cases:
        got = _refused_grant(ctx, kms, key_id, grantee, operations)
        expected = (
            "ValidationException",
            f"Operations [{invalid}] are not supported when creating a grant for {kind}. "
            f"Valid operations are {valid}",
        )
        assert got == expected, f"CreateGrant {operations!r} on {kind}: expected {expected!r}, got {got!r}"

    # Control, made after every refusal: operations within each key's usage are granted. Once a
    # later grant lists, an earlier one recorded on the same key would list too.
    controls = []
    for label, key_id, operations in (
        ("symmetric", symmetric, ["Encrypt", "Decrypt"]),
        ("HMAC", mac, ["GenerateMac"]),
        ("signing", signing, ["Sign"]),
    ):
        made = kms.create_grant(KeyId=key_id, GranteePrincipal=grantee, Operations=operations)
        ctx.on_cleanup(lambda k=key_id, g=made["GrantId"]: kms.revoke_grant(KeyId=k, GrantId=g))
        assert _GRANT_ID.fullmatch(made["GrantId"]), (
            f"CreateGrant on the {label} key returned a GrantId not of the 64-hex form: {made['GrantId']!r}"
        )
        controls.append((label, key_id, {made["GrantId"]: sorted(operations)}))

    # Independent read: each key lists its control grant and nothing else. ListGrants is
    # eventually consistent, so poll until the control grant is visible.
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    for label, key_id, want in controls:
        while True:
            listed = {g: sorted(ops) for g, ops in _grant_ids(kms, key_id).items()}
            if set(want) <= set(listed) or time.monotonic() > deadline:
                break
            time.sleep(2)
        assert listed == want, f"the {label} key lists grants {listed!r}, expected only its control {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
