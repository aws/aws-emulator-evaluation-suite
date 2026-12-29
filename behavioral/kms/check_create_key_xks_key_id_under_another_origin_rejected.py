"""create-key-xks-key-id-under-another-origin-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-xks-key-id-under-another-origin-rejected"
GROUP = "key-origin"
SERVICES = ["kms"]

# The form KMS documents for the id of a single-Region key.
KEY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

ORIGIN_MESSAGE = "If you specify an XksKeyId, the value of Origin must be EXTERNAL_KEY_STORE"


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


def _make_key(ctx, kms, **params) -> str:
    made = kms.create_key(
        Description=ctx.unique_name("sim2real-xks-other-origin-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        **params,
    )
    key_id = made["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _schedule_deletion(kms, k))
    assert KEY_ID.fullmatch(key_id), f"CreateKey returned a KeyId of {len(key_id)} characters, not a UUID"
    return key_id


def _refusal(ctx, kms, **params) -> tuple[str, str]:
    """(code, message) of a CreateKey that must be refused; a key it makes anyway is scheduled
    for deletion and the success raises."""
    try:
        key_id = _make_key(ctx, kms, **params)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"CreateKey with {params!r} was accepted and made {key_id!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """XksKeyId is valid only with Origin EXTERNAL_KEY_STORE: under AWS_KMS, EXTERNAL or no
    Origin CreateKey is refused, and each request without XksKeyId makes its key.
    """
    kms = ctx.client("kms")
    external_key_id = "sim2real-external-key-02"
    control_ids = []

    for origin in ("AWS_KMS", "EXTERNAL", None):
        params = {} if origin is None else {"Origin": origin}
        got = _refusal(ctx, kms, XksKeyId=external_key_id, **params)
        assert got == ("ValidationException", ORIGIN_MESSAGE), (
            f"XksKeyId with Origin {origin!r} answered {got!r}"
        )

        # Legal neighbour: the same request without XksKeyId makes a key of that origin.
        key_id = _make_key(ctx, kms, **params)
        control_ids.append(key_id)
        meta = _describe(kms, key_id)
        expected_origin = origin or "AWS_KMS"
        observed = (meta["Origin"], "XksKeyConfiguration" in meta)
        assert observed == (expected_origin, False), (
            f"without XksKeyId, Origin {origin!r} should read back as {expected_origin!r} with no "
            f"external key; DescribeKey gave (origin, has xks) {observed!r}"
        )

    assert len(set(control_ids)) == 3, (
        f"three CreateKey calls returned {len(set(control_ids))} distinct KeyIds, not 3"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
