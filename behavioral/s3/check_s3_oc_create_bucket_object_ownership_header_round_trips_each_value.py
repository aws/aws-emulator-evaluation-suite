"""s3-oc-create-bucket-object-ownership-header-round-trips-each-value."""

from __future__ import annotations


from behavioral_harness import tags


CHECK = "s3-oc-create-bucket-object-ownership-header-round-trips-each-value"
GROUP = "ownership-controls-round-trip"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateBucket's ObjectOwnership header lands as the bucket's single rule, for each of the three values.

    The x-amz-object-ownership HEADER comes back as the GetBucketOwnershipControls XML BODY; one
    bucket per value, so storing only the default fails two of them.
    """
    s3 = ctx.client("s3")
    seen = {}
    for value in ("BucketOwnerEnforced", "BucketOwnerPreferred", "ObjectWriter"):
        bucket = _new_bucket(ctx, s3, "sim2real-oc-hdr-", ObjectOwnership=value)
        seen[value] = _rules(s3, bucket)
    assert len(seen) == 3, f"expected three buckets, one per ObjectOwnership value; got {seen!r}"
    for value, rules in seen.items():
        assert rules == [value], (
            f"CreateBucket(ObjectOwnership={value!r}) must read back as exactly [{value!r}]; got {rules!r}"
        )


# ===== helpers (self-contained) =====

def _new_bucket(ctx, s3, prefix: str, **create_kwargs) -> str:
    """Create a bucket in the client's region and register its teardown immediately."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
