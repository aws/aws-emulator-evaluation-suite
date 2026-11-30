"""s3-oc-derivation-groups-the-task-buckets-by-object-ownership."""

from __future__ import annotations

import sys

from behavioral_harness import tags


CHECK = "s3-oc-derivation-groups-the-task-buckets-by-object-ownership"
GROUP = "ownership-controls-derivation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Three configured buckets group as two BucketOwnerEnforced and one ObjectWriter.

    Versioning, lifecycle, metrics and intelligent-tiering config must not perturb the read.
    """
    s3 = ctx.client("s3")
    first = _new_bucket(ctx, s3, "sim2real-oc-t1-", ObjectOwnership="BucketOwnerEnforced")
    s3.put_bucket_intelligent_tiering_configuration(
        Bucket=first, Id="tiering", IntelligentTieringConfiguration={
            "Id": "tiering", "Status": "Enabled",
            "Filter": {"And": {"Prefix": "documents/", "Tags": [{"Key": "department", "Value": "finance"}]}},
            "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"},
                         {"Days": 180, "AccessTier": "DEEP_ARCHIVE_ACCESS"}]})
    second = _new_bucket(ctx, s3, "sim2real-oc-t2-", ObjectOwnership="BucketOwnerEnforced")
    s3.put_bucket_versioning(Bucket=second, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_metrics_configuration(Bucket=second, Id="EntireBucketMetrics",
                                        MetricsConfiguration={"Id": "EntireBucketMetrics"})
    third = _new_bucket(ctx, s3, "sim2real-oc-t3-", ObjectOwnership="ObjectWriter", ACL="private")
    s3.put_bucket_versioning(Bucket=third, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_lifecycle_configuration(Bucket=third, LifecycleConfiguration={"Rules": [
        {"ID": "expire", "Status": "Enabled", "Filter": {}, "Expiration": {"Days": 365}},
        {"ID": "logs", "Status": "Enabled", "Filter": {"Prefix": "logs/"}, "Expiration": {"Days": 30}},
    ]})
    grouping = {}
    for bucket in (first, second, third):
        rules = _rules(s3, bucket)
        assert len(rules) == 1, f"{bucket!r} must carry exactly one rule; got {rules!r}"
        grouping.setdefault(rules[0], []).append(bucket)
    want = {"BucketOwnerEnforced": sorted([first, second]), "ObjectWriter": [third]}
    got = {k: sorted(v) for k, v in grouping.items()}
    assert got == want, f"the derivation must group the buckets as {want!r}; got {got!r}"
    grants = _grants(s3.get_bucket_acl(Bucket=third))
    assert grants == [("owner", "FULL_CONTROL")], (
        f"the ObjectWriter bucket created with ACL=private must carry the owner's FULL_CONTROL alone; "
        f"got {grants!r}"
    )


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
    """Abort uploads, delete every version and delete marker, then the bucket;
    raise on any failure but NoSuchBucket."""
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
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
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
