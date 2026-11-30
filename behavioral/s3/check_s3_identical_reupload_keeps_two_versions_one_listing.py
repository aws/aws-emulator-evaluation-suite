"""s3-identical-reupload-keeps-two-versions-one-listing."""

from __future__ import annotations

import hashlib

from behavioral_harness import tags

CHECK = "s3-identical-reupload-keeps-two-versions-one-listing"
GROUP = "bucket-compare"
SERVICES = ["s3"]

# The assertions depend on this exact 14-byte length.
_BODY = b"Hello world!!."
_DIR1 = "mydocuments/"
_LEAF = "sample.txt"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Re-uploading identical bytes to a versioned bucket mints a second version with the same
    ETag and size, and only the newer version IsLatest, while ListObjectsV2 still lists the key once.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, "sim2real-scn-reup-")
    key = _DIR1 + _LEAF
    first = s3.put_object(Bucket=bucket, Key=key, Body=_BODY)["VersionId"]
    second = s3.put_object(Bucket=bucket, Key=key, Body=_BODY)["VersionId"]
    assert first != second, f"two puts must mint two version ids; both are {first!r}"

    listed = _list_all(s3, bucket)
    assert [(o["Key"], o["Size"]) for o in listed] == [(key, 14)], (
        f"ListObjectsV2 shows current versions only, so one 14-byte key; got {listed!r}"
    )
    versions = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        versions.extend(page.get("Versions") or [])
    assert len(versions) == 2, f"two versions must be retained; got {versions!r}"
    assert {v["VersionId"] for v in versions} == {first, second}, (
        f"the retained ids must be {sorted([first, second])!r}; got "
        f"{sorted(v['VersionId'] for v in versions)!r}"
    )
    assert {(v["ETag"], v["Size"]) for v in versions} == {(_md5_etag(_BODY), 14)}, (
        f"both versions hold the same bytes; got {[(v['ETag'], v['Size']) for v in versions]!r}"
    )
    latest = [v["VersionId"] for v in versions if v["IsLatest"]]
    assert latest == [second], f"exactly the newer version {second!r} is latest; got {latest!r}"


def _make_bucket(ctx, prefix: str, *, hardened: bool = True) -> str:
    """A bucket under ctx.unique_name, cleanup registered at once; optionally hardened like the estate.

    The estate's buckets are versioned, SSE-S3 by default, fully public-access-blocked and carry an
    enforce-TLS deny policy. Cleanup is registered BEFORE the hardening calls so a failure in any of
    them cannot strand the bucket.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is region-pinned S3 behaviour: there CreateBucket must OMIT LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    if hardened:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
        s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            },
        )
        s3.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
    return bucket


def _list_all(s3, bucket: str, **kwargs) -> list[dict]:
    """Every ListObjectsV2 Contents entry, paginated: page one is not the answer."""
    out: list[dict] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, **kwargs):
        out.extend(page.get("Contents") or [])
    return out


def _md5_etag(body: bytes) -> str:
    """The quoted ETag S3 gives a single-part, SSE-S3 (or unencrypted) object: its hex MD5."""
    return '"' + hashlib.md5(body).hexdigest() + '"'


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket.

    The estate's buckets are versioned, so a plain delete_object leaves noncurrent versions behind
    and delete_bucket fails BucketNotEmpty.
    """
    from botocore.exceptions import ClientError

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
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        # NoSuchBucket: the check already deleted it as part of what it grades -- nothing leaked.
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
