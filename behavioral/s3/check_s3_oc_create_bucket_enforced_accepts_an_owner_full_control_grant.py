"""s3-oc-create-bucket-enforced-accepts-an-owner-full-control-grant."""

from __future__ import annotations


from behavioral_harness import tags


CHECK = "s3-oc-create-bucket-enforced-accepts-an-owner-full-control-grant"
GROUP = "ownership-controls-round-trip"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateBucket with BucketOwnerEnforced accepts ACL=private and a FULL_CONTROL grant naming the
    owner's own canonical id, and both buckets read back as BucketOwnerEnforced with only the owner's
    FULL_CONTROL grant."""
    s3 = ctx.client("s3")
    owner_id = s3.list_buckets(MaxBuckets=1)["Owner"]["ID"]
    by_grant = _new_bucket(ctx, s3, "sim2real-oc-ofc-", ObjectOwnership="BucketOwnerEnforced",
                           GrantFullControl=f'id="{owner_id}"')
    by_canned = _new_bucket(ctx, s3, "sim2real-oc-priv-", ObjectOwnership="BucketOwnerEnforced",
                            ACL="private")
    for bucket in (by_grant, by_canned):
        rules = _rules(s3, bucket)
        assert rules == ["BucketOwnerEnforced"], f"{bucket!r} must be BucketOwnerEnforced; got {rules!r}"
        grants = _grants(s3.get_bucket_acl(Bucket=bucket))
        assert grants == [("owner", "FULL_CONTROL")], (
            f"{bucket!r} must carry the owner's FULL_CONTROL alone; got {grants!r}"
        )


def _new_bucket(ctx, s3, prefix: str, **create_kwargs) -> str:
    """Create a bucket in the target's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    _create(ctx, s3, bucket, **create_kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _create(ctx, s3, bucket: str, **create_kwargs) -> dict:
    """CreateBucket with the region's location constraint; the caller owns the teardown."""
    kwargs = {"Bucket": bucket, **create_kwargs}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return s3.create_bucket(**kwargs)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Abort uploads, delete every version and delete marker, then the bucket; raise unless already gone."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _rules(s3, bucket: str, **kwargs) -> list:
    """GetBucketOwnershipControls as the ordered list of ObjectOwnership values it carries."""
    resp = s3.get_bucket_ownership_controls(Bucket=bucket, **kwargs)
    return [r.get("ObjectOwnership") for r in resp["OwnershipControls"]["Rules"]]


def _grants(acl: dict) -> list:
    """An ACL's grants as sorted (grantee, permission) pairs; the bucket owner reads as "owner".

    The canonical id is account-specific, so it is compared against the ACL's own Owner rather than
    written into the check.
    """
    owner = acl["Owner"]["ID"]
    out = []
    for g in acl.get("Grants") or []:
        grantee = g["Grantee"]
        if grantee.get("Type") == "CanonicalUser":
            who = "owner" if grantee.get("ID") == owner else "other:" + str(grantee.get("ID"))
        else:
            who = "group:" + str(grantee.get("URI", "")).rsplit("/", 1)[-1]
        out.append((who, g["Permission"]))
    return sorted(out)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
