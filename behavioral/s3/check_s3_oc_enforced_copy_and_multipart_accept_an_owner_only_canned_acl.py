"""s3-oc-enforced-copy-and-multipart-accept-an-owner-only-canned-acl."""

from __future__ import annotations

import sys

from behavioral_harness import tags


CHECK = "s3-oc-enforced-copy-and-multipart-accept-an-owner-only-canned-acl"
GROUP = "ownership-enforced-object-acls"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Under BucketOwnerEnforced, CopyObject and CreateMultipartUpload accept ACL=bucket-owner-read.

    The owner-only exemption applies to every object-creating route, not just PutObject.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-oc-routes-")
    s3.put_object(Bucket=bucket, Key="src", Body=b"source-bytes")
    s3.copy_object(Bucket=bucket, Key="copied", CopySource={"Bucket": bucket, "Key": "src"},
                   ACL="bucket-owner-read")
    up = s3.create_multipart_upload(Bucket=bucket, Key="multi", ACL="bucket-owner-read")
    part = s3.upload_part(Bucket=bucket, Key="multi", UploadId=up["UploadId"], PartNumber=1,
                          Body=b"multipart-bytes")
    s3.complete_multipart_upload(
        Bucket=bucket, Key="multi", UploadId=up["UploadId"],
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]})
    keys = _keys(s3, bucket)
    assert keys == ["copied", "multi", "src"], f"both routes must create their object; listing {keys!r}"
    want = {"copied": b"source-bytes", "multi": b"multipart-bytes"}
    for key, data in want.items():
        got = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert got == data, f"{key!r} must read back {data!r}; got {got!r}"
        grants = _grants(s3.get_object_acl(Bucket=bucket, Key=key))
        assert grants == [("owner", "FULL_CONTROL")], (
            f"{key!r}, created with ACL=bucket-owner-read under BucketOwnerEnforced, must carry only the "
            f"owner's FULL_CONTROL; got {grants!r}"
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
    """Abort uploads, delete every version and delete marker, then the bucket; raise on any failure but NoSuchBucket."""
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


def _keys(s3, bucket: str) -> list:
    """Every key in the bucket, paginated."""
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
