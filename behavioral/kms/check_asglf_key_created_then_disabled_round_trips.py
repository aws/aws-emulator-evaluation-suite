"""asglf-key-created-then-disabled-round-trips."""

from __future__ import annotations


from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asglf-key-created-then-disabled-round-trips"
GROUP = "environment-fidelity"
SERVICES = ["kms"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new customer key round-trips its defaults (CUSTOMER, SYMMETRIC_DEFAULT, ENCRYPT_DECRYPT,
    AWS_KMS, single-region, rotation off); disabled, it reads Disabled via id, ARN and alias, a
    second DisableKey is a no-op, and the omitted DeletionDate/ValidTo stay absent.
    """
    kms = ctx.client("kms")
    desc = ctx.unique_name("sim2real-asglf-rt-")
    meta = kms.create_key(Description=desc, Tags=[{"TagKey": "sim2real",
                                                   "TagValue": "asglf"}])["KeyMetadata"]
    kid, arn = meta["KeyId"], meta["Arn"]
    ctx.on_cleanup(lambda: _quiet(lambda: kms.schedule_key_deletion(
        KeyId=kid, PendingWindowInDays=7)))
    got = {k: meta.get(k) for k in ("Description", "KeyManager", "KeySpec", "KeyUsage", "Origin",
                                     "MultiRegion", "Enabled", "KeyState",
                                     "EncryptionAlgorithms")}
    assert got == {"Description": desc, "KeyManager": "CUSTOMER", "KeySpec": "SYMMETRIC_DEFAULT",
                   "KeyUsage": "ENCRYPT_DECRYPT", "Origin": "AWS_KMS", "MultiRegion": False,
                   "Enabled": True, "KeyState": "Enabled",
                   "EncryptionAlgorithms": ["SYMMETRIC_DEFAULT"]}, f"CreateKey returned {got!r}"
    rot = kms.get_key_rotation_status(KeyId=kid)["KeyRotationEnabled"]
    assert rot is False, f"rotation should default off, got {rot!r}"
    tags_ = kms.list_resource_tags(KeyId=kid)["Tags"]
    assert tags_ == [{"TagKey": "sim2real", "TagValue": "asglf"}], f"tags read {tags_!r}"

    alias = "alias/" + ctx.unique_name("sim2real-asglf-")
    kms.create_alias(AliasName=alias, TargetKeyId=kid)
    ctx.on_cleanup(lambda: _quiet(lambda: kms.delete_alias(AliasName=alias)))
    kms.disable_key(KeyId=kid)
    kms.disable_key(KeyId=kid)  # idempotent: a second disable is not an error
    views = {}
    for ref in (kid, arn, alias):
        m = kms.describe_key(KeyId=ref)["KeyMetadata"]
        views[ref] = (m["KeyId"], m["Enabled"], m["KeyState"])
    assert set(views.values()) == {(kid, False, "Disabled")}, (
        f"the three references disagree on the disabled key: {views!r}")
    final = kms.describe_key(KeyId=kid)["KeyMetadata"]
    present = sorted(k for k in ("DeletionDate", "ValidTo", "PendingDeletionWindowInDays")
                     if k in final)
    assert present == [], f"properties never set came back present: {present!r}"


def _quiet(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
