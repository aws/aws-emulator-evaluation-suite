"""asglf-pending-deletion-key-rejects-enable-and-cancel-returns-disabled."""

from __future__ import annotations


from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asglf-pending-deletion-key-rejects-enable-and-cancel-returns-disabled"
GROUP = "negative-boundary"
SERVICES = ["kms"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A key scheduled for deletion is PendingDeletion with a 7-day window and DeletionDate;
    EnableKey, DisableKey and Encrypt raise KMSInvalidStateException; CancelKeyDeletion returns it
    to Disabled (not Enabled) with no DeletionDate, and only then does EnableKey succeed.
    """
    kms = ctx.client("kms")
    key = _key(ctx, "pend")
    kid = key["KeyId"]
    sched = kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7)
    got = (sched.get("KeyState"), sched.get("PendingWindowInDays"), "DeletionDate" in sched)
    assert got == ("PendingDeletion", 7, True), f"ScheduleKeyDeletion answered {got!r}"
    meta = kms.describe_key(KeyId=kid)["KeyMetadata"]
    assert (meta["KeyState"], meta["Enabled"]) == ("PendingDeletion", False), (
        f"after scheduling deletion DescribeKey reads {(meta['KeyState'], meta['Enabled'])!r}")

    codes = {
        "EnableKey": _error_code(lambda: kms.enable_key(KeyId=kid)),
        "DisableKey": _error_code(lambda: kms.disable_key(KeyId=kid)),
        "Encrypt": _error_code(lambda: kms.encrypt(KeyId=kid, Plaintext=b"x")),
    }
    assert codes == dict.fromkeys(codes, "KMSInvalidStateException"), (
        f"operations on a pending-deletion key returned {codes!r}")

    kms.cancel_key_deletion(KeyId=kid)
    meta = kms.describe_key(KeyId=kid)["KeyMetadata"]
    assert (meta["KeyState"], meta["Enabled"], "DeletionDate" in meta) == (
        "Disabled", False, False), f"a cancelled deletion should land Disabled: {meta!r}"
    kms.enable_key(KeyId=kid)
    state = kms.describe_key(KeyId=kid)["KeyMetadata"]["KeyState"]
    assert state == "Enabled", f"EnableKey after the cancel left the key {state!r}"


def _error_code(fn) -> str:
    """The AWS error code fn() raises. RAISES if the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _key(ctx, label: str) -> dict:
    """A fresh symmetric customer key; its 7-day scheduled deletion is registered first."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=ctx.unique_name(f"sim2real-asglf-{label}-"),
                          Tags=[{"TagKey": "sim2real", "TagValue": "asglf"}])["KeyMetadata"]
    ctx.on_cleanup(lambda: _quiet(lambda: kms.schedule_key_deletion(
        KeyId=meta["KeyId"], PendingWindowInDays=7)))
    return meta


def _quiet(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
