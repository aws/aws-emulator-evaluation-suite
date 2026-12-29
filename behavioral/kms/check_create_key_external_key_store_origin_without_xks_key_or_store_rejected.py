"""create-key-external-key-store-origin-without-xks-key-or-store-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-external-key-store-origin-without-xks-key-or-store-rejected"
GROUP = "key-origin"
SERVICES = ["kms"]

# The form KMS documents for the id of a single-Region key.
KEY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _describe(kms, key_id: str) -> dict:
    """DescribeKey, retried a bounded number of times while a new key is not yet visible."""
    for attempt in range(8):
        try:
            return kms.describe_key(KeyId=key_id)["KeyMetadata"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException" or attempt == 7:
                raise
        time.sleep(min(2.0, 0.25 * 2**attempt))
    raise AssertionError("unreachable")


def _schedule_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion in 7 days; a key already pending deletion counts as done."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _new_key(ctx, kms, **params) -> dict:
    made = kms.create_key(
        Description=ctx.unique_name("sim2real-xks-origin-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        **params,
    )
    key_id = made["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _schedule_deletion(kms, k))
    assert KEY_ID.fullmatch(key_id), f"CreateKey returned a KeyId of {len(key_id)} characters, not a UUID"
    return made["KeyMetadata"]


def _refusal(ctx, kms, **params) -> tuple[str, str]:
    """(code, message) of a CreateKey that must be refused; a key it makes anyway is scheduled
    for deletion and the success raises."""
    try:
        meta = _new_key(ctx, kms, **params)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"CreateKey with {params!r} was accepted and made {meta['KeyId']!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Origin EXTERNAL_KEY_STORE is refused without an XksKeyId, and with one but no
    CustomKeyStoreId; the same request with Origin EXTERNAL makes a key awaiting its material.
    """
    kms = ctx.client("kms")
    external_key_id = "sim2real-external-key-01"

    without_key = _refusal(ctx, kms, Origin="EXTERNAL_KEY_STORE")
    assert without_key == (
        "ValidationException",
        "An XksKeyId is required to create a KMS key in an external key store.",
    ), f"EXTERNAL_KEY_STORE with no XksKeyId answered {without_key!r}"

    without_store = _refusal(ctx, kms, Origin="EXTERNAL_KEY_STORE", XksKeyId=external_key_id)
    assert without_store == ("ValidationException", "Please specify Custom Key Store ID"), (
        f"EXTERNAL_KEY_STORE with an XksKeyId but no CustomKeyStoreId answered {without_store!r}"
    )

    # Legal neighbour: only the origin differs, and the key is made without key material.
    control = _new_key(ctx, kms, Origin="EXTERNAL")
    described = _describe(kms, control["KeyId"])
    observed = (
        described["Origin"],
        described["KeyState"],
        described["KeySpec"],
        described["KeyUsage"],
        "XksKeyConfiguration" in described,
        "CustomKeyStoreId" in described,
    )
    assert observed == ("EXTERNAL", "PendingImport", "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", False, False), (
        "an EXTERNAL-origin key should read back pending import, symmetric, outside any key "
        f"store; DescribeKey gave (origin, state, spec, usage, has xks, has store) {observed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
