"""s3-copy-object-metadata-directive-replace-drops-prior-keys."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-copy-object-metadata-directive-replace-drops-prior-keys"
GROUP = "metadata-directive"
SERVICES = ["s3"]

_BODY = b"deal_id,merchant_id,status\nD1,M1,ACTIVE\n"
_ORIGINAL_METADATA = {"origin": "legacy", "batch": "7"}


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """CopyObject with MetadataDirective=COPY carries user metadata verbatim, while REPLACE makes
    the supplied set the only metadata (prior keys dropped, body unchanged) and the owner holds
    exactly FULL_CONTROL.
    """
    s3 = ctx.client("s3")

    src = ctx.unique_name("sim2real-scn-syncsrc-")
    dst = ctx.unique_name("sim2real-scn-syncdst-")
    for bucket in (src, dst):
        kwargs = {"Bucket": bucket}
        if ctx.region != "us-east-1":
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
        s3.create_bucket(**kwargs)
        ctx.on_cleanup(lambda b=bucket: _empty_and_delete_bucket(ctx, b))

    s3.put_object(
        Bucket=src,
        Key="deals.csv",
        Body=_BODY,
        Metadata=dict(_ORIGINAL_METADATA),
        ContentType="text/csv",
    )
    seeded = s3.head_object(Bucket=src, Key="deals.csv")
    assert seeded["Metadata"] == _ORIGINAL_METADATA, (
        f"setup put two metadata keys but HeadObject on the source reports "
        f"{seeded['Metadata']!r}"
    )

    s3.copy_object(
        Bucket=dst,
        Key="copied/deals.csv",
        CopySource={"Bucket": src, "Key": "deals.csv"},
        MetadataDirective="COPY",
    )
    copied = s3.head_object(Bucket=dst, Key="copied/deals.csv")
    assert copied["Metadata"] == _ORIGINAL_METADATA, (
        f"MetadataDirective=COPY must carry the source metadata across verbatim; got "
        f"{copied['Metadata']!r}"
    )
    assert copied["ContentType"] == "text/csv", (
        f"MetadataDirective=COPY must carry ContentType across; got {copied['ContentType']!r}"
    )

    s3.copy_object(
        Bucket=dst,
        Key="migrated/deals.csv",
        CopySource={"Bucket": src, "Key": "deals.csv"},
        MetadataDirective="REPLACE",
        Metadata={"migrated": "true"},
        ACL="bucket-owner-full-control",
    )
    replaced = s3.head_object(Bucket=dst, Key="migrated/deals.csv")
    assert replaced["Metadata"] == {"migrated": "true"}, (
        f"MetadataDirective=REPLACE must make the supplied metadata the ONLY metadata; got "
        f"{replaced['Metadata']!r} -- the prior keys "
        f"{sorted(_ORIGINAL_METADATA)!r} were merged in rather than dropped"
    )
    assert "origin" not in replaced["Metadata"] and "batch" not in replaced["Metadata"], (
        f"the replaced object still carries legacy metadata: {replaced['Metadata']!r}"
    )
    # The body is untouched by a metadata replace -- otherwise "the metadata was replaced" could
    # be true of an empty object.
    body = s3.get_object(Bucket=dst, Key="migrated/deals.csv")["Body"].read()
    assert body == _BODY, f"REPLACE altered the object body: {body!r}"

    # New buckets default to BucketOwnerEnforced, so the owner grant is the only grant there can be.
    acl = s3.get_object_acl(Bucket=dst, Key="migrated/deals.csv")
    perms = sorted(g["Permission"] for g in acl.get("Grants") or [])
    assert perms == ["FULL_CONTROL"], (
        f"expected the bucket owner to hold exactly FULL_CONTROL on the synced object, got "
        f"grants {acl.get('Grants')!r}"
    )
    owner_ids = {(g.get("Grantee") or {}).get("ID") for g in acl.get("Grants") or []}
    assert owner_ids == {acl["Owner"]["ID"]}, (
        f"the only grantee must be the bucket owner {acl['Owner']['ID']!r}, got {owner_ids!r}"
    )


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
