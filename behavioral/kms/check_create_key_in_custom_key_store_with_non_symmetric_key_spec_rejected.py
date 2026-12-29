"""create-key-in-custom-key-store-with-non-symmetric-key-spec-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-in-custom-key-store-with-non-symmetric-key-spec-rejected"
GROUP = "custom-key-store"
SERVICES = ["kms"]

# A store id of the documented form that this account never created.
_ABSENT_STORE = "cks-5e1f0c9a2b7d4e6f8"


def _key_cleanup(ctx, kms, key_id):
    def schedule():
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise

    ctx.on_cleanup(schedule)


def _refused_create(ctx, kms, **kwargs):
    """(Error.Code, Error.Message) of a CreateKey expected to fail; a key it makes is scheduled."""
    try:
        made = kms.create_key(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    _key_cleanup(ctx, kms, made["KeyMetadata"]["KeyId"])
    raise AssertionError(f"CreateKey {sorted(kwargs)!r} was accepted: {made['KeyMetadata']!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A custom key store holds only SYMMETRIC_DEFAULT keys: CreateKey naming a store with any
    other KeySpec is refused on the key spec before the store is looked up.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/key-store-overview.html
    """
    kms = ctx.client("kms")
    tagset = [{"TagKey": "sim2real", "TagValue": CHECK}]

    # Control: the same asymmetric spec is accepted for a key KMS holds itself.
    made = kms.create_key(
        Description=ctx.unique_name("sim2real-kms-cks-spec-"),
        KeySpec="RSA_2048",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=tagset,
    )
    control_id = made["KeyMetadata"]["KeyId"]
    _key_cleanup(ctx, kms, control_id)
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", control_id), (
        f"CreateKey returned a KeyId not of the UUID form: {control_id!r}"
    )
    meta = kms.describe_key(KeyId=control_id)["KeyMetadata"]
    seen = (meta["KeySpec"], meta["Origin"], meta["KeyState"])
    assert seen == ("RSA_2048", "AWS_KMS", "Enabled"), (
        f"the RSA_2048 control key reads back (KeySpec, Origin, KeyState) {seen!r}"
    )

    # Legal neighbour: the default spec gets past validation and fails only on the missing store.
    for origin, extra in (("AWS_CLOUDHSM", {}), ("EXTERNAL_KEY_STORE", {"XksKeyId": "sim2real-xks-key"})):
        got = _refused_create(
            ctx, kms, CustomKeyStoreId=_ABSENT_STORE, Origin=origin, Tags=tagset, **extra
        )
        assert got == ("CustomKeyStoreNotFoundException", ""), (
            f"SYMMETRIC_DEFAULT with Origin {origin} in a store that does not exist gave {got!r}"
        )

    cases = (
        ("AWS_CLOUDHSM", "RSA_2048", "ENCRYPT_DECRYPT", {}),
        ("AWS_CLOUDHSM", "HMAC_256", "GENERATE_VERIFY_MAC", {}),
        ("EXTERNAL_KEY_STORE", "RSA_2048", "SIGN_VERIFY", {"XksKeyId": "sim2real-xks-key"}),
    )
    for origin, spec, usage, extra in cases:
        got = _refused_create(
            ctx,
            kms,
            CustomKeyStoreId=_ABSENT_STORE,
            Origin=origin,
            KeySpec=spec,
            KeyUsage=usage,
            Tags=tagset,
            **extra,
        )
        expected = ("ValidationException", f"KeySpec {spec} is not supported for Origin {origin}")
        assert got == expected, f"KeySpec {spec} with Origin {origin}: expected {expected!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
