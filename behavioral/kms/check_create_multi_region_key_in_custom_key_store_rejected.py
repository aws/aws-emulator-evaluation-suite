"""create-multi-region-key-in-custom-key-store-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-multi-region-key-in-custom-key-store-rejected"
GROUP = "custom-key-store"
SERVICES = ["kms"]

# A store id of the documented form that this account never created.
_NEVER_CREATED_STORE = "cks-9d3a6b0e4c8f1a2b7"


def _schedule_on_cleanup(ctx, kms, key_id):
    def schedule():
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise

    ctx.on_cleanup(schedule)


def _refusal(ctx, kms, **kwargs):
    """The (code, message) a CreateKey is refused with; an accepted key is scheduled, then raises."""
    try:
        made = kms.create_key(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    _schedule_on_cleanup(ctx, kms, made["KeyMetadata"]["KeyId"])
    raise AssertionError(f"CreateKey with {sorted(kwargs)!r} succeeded: {made['KeyMetadata']!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A key in a custom key store is single-Region: CreateKey with MultiRegion=true and a store id
    is refused for its multi-Region flag, while the single-Region request only misses the store.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/key-store-overview.html
    """
    kms = ctx.client("kms")
    tagset = [{"TagKey": "sim2real", "TagValue": CHECK}]

    # Control: a multi-Region primary key is accepted when KMS holds the key material.
    made = kms.create_key(
        Description=ctx.unique_name("sim2real-kms-cks-mrk-"), MultiRegion=True, Tags=tagset
    )
    primary_id = made["KeyMetadata"]["KeyId"]
    _schedule_on_cleanup(ctx, kms, primary_id)
    meta = kms.describe_key(KeyId=primary_id)["KeyMetadata"]
    shape = (meta["MultiRegion"], meta["MultiRegionConfiguration"]["MultiRegionKeyType"])
    assert shape == (True, "PRIMARY"), f"the multi-Region control key reads back {shape!r}"
    assert primary_id.startswith("mrk-"), f"a multi-Region key id starts with mrk-, got {primary_id!r}"

    # Legal neighbour: the single-Region form fails only because the store does not exist.
    got = _refusal(
        ctx, kms, CustomKeyStoreId=_NEVER_CREATED_STORE, Origin="AWS_CLOUDHSM",
        MultiRegion=False, Tags=tagset,
    )
    assert got == ("CustomKeyStoreNotFoundException", ""), (
        f"a single-Region key in a store that does not exist gave {got!r}"
    )

    got = _refusal(
        ctx, kms, CustomKeyStoreId=_NEVER_CREATED_STORE, Origin="AWS_CLOUDHSM",
        MultiRegion=True, Tags=tagset,
    )
    expected = (
        "ValidationException",
        "Multi-Region keys are not supported in custom key stores. ORIGIN is AWS_CLOUDHSM",
    )
    assert got == expected, f"MultiRegion=true in a custom key store: expected {expected!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
