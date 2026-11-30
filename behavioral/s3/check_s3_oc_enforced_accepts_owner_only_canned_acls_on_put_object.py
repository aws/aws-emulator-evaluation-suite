"""s3-oc-enforced-accepts-owner-only-canned-acls-on-put-object."""

from __future__ import annotations

import sys

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-oc-enforced-accepts-owner-only-canned-acls-on-put-object"
GROUP = "ownership-enforced-object-acls"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Under BucketOwnerEnforced, PutObject still accepts the canned ACLs that grant only the owner.

    ACLs-disabled is not "every ACL header is refused": private, bucket-owner-full-control and
    bucket-owner-read are all accepted, and the stored object's ACL is the owner's FULL_CONTROL alone.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-oc-canned-")
    canned = ("private", "bucket-owner-full-control", "bucket-owner-read")
    for i, acl in enumerate(canned):
        s3.put_object(Bucket=bucket, Key=f"obj-{i}", Body=f"payload-{acl}".encode(), ACL=acl)
    keys = _keys(s3, bucket)
    assert keys == [f"obj-{i}" for i in range(len(canned))], (
        f"all {len(canned)} writes must be stored; listing shows {keys!r}"
    )
    for i, acl in enumerate(canned):
        data = s3.get_object(Bucket=bucket, Key=f"obj-{i}")["Body"].read()
        assert data == f"payload-{acl}".encode(), f"obj-{i} (ACL={acl!r}) reads back {data!r}"
        grants = _grants(s3.get_object_acl(Bucket=bucket, Key=f"obj-{i}"))
        assert grants == [("owner", "FULL_CONTROL")], (
            f"an object written with ACL={acl!r} into an ACL-disabled bucket must carry only the "
            f"owner's FULL_CONTROL; got {grants!r}"
        )


def _new_bucket(ctx, s3, prefix: str, **create_kwargs) -> str:
    """Create a bucket in the account's region and register its teardown immediately."""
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
    result = s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return result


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
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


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
