"""mbes-seeded-service-bucket-holds-two-current-versions."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "mbes-seeded-service-bucket-holds-two-current-versions"
GROUP = "environment-fidelity"
SERVICES = ["s3"]

#: The seeded bytes the read-back assertions compare against.
_FILE1 = b"sample content 1"
_FILE2 = b"sample content 2"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A seeded versioned bucket holds exactly the two derived keys, each with one current version.

    No DeleteMarkers key is returned, and the bucket default applies SSE-S3 to unencrypted puts.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "auth")
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }],
    }))

    service = bucket.split("-service-", 1)[0]
    seed = {f"{service}-file1.txt": _FILE1, f"{service}-file2.txt": _FILE2}
    for key, body in seed.items():
        # No ServerSideEncryption on the request: the bucket default must apply it.
        s3.put_object(Bucket=bucket, Key=key, Body=body)

    assert s3.get_bucket_versioning(Bucket=bucket).get("Status") == "Enabled", (
        "the seeded bucket must report versioning Enabled"
    )
    resp = s3.list_object_versions(Bucket=bucket)
    versions = resp.get("Versions") or []
    assert len(versions) == 2, (
        f"two seeded keys must list exactly two versions; listed {[v['Key'] for v in versions]!r}"
    )
    assert sorted(v["Key"] for v in versions) == sorted(seed), (
        f"the listed keys must be the derived seed keys {sorted(seed)!r}; got "
        f"{sorted(v['Key'] for v in versions)!r}"
    )
    assert all(v["IsLatest"] is True for v in versions), (
        f"each key's only version must be its latest; got {[(v['Key'], v['IsLatest']) for v in versions]!r}"
    )
    assert all(v["VersionId"] and v["VersionId"] != "null" for v in versions), (
        f"a versioned bucket must mint a real version id; got {[v['VersionId'] for v in versions]!r}"
    )
    assert "DeleteMarkers" not in resp, (
        f"a bucket that never saw a delete must OMIT DeleteMarkers, not list it empty; got "
        f"{resp.get('DeleteMarkers')!r}"
    )
    assert resp.get("IsTruncated") is False, f"two versions must fit one page; got {resp.get('IsTruncated')!r}"

    for key, body in seed.items():
        got = s3.get_object(Bucket=bucket, Key=key)
        assert got["Body"].read() == body, f"{key} must read back as seeded"
        assert got.get("ServerSideEncryption") == "AES256", (
            f"the bucket default must encrypt {key} with SSE-S3; it reports "
            f"{got.get('ServerSideEncryption')!r}"
        )


def _bucket(ctx, label: str, *, versioned: bool = True) -> str:
    """A versioned SSE-S3 bucket with public access blocked and a `<service>-service-` name infix.

    Cleanup is registered right after the create so a failing configuration call cannot strand it.
    """
    s3 = ctx.client("s3")
    name = ctx.unique_name(f"sim2real-mbes-{label}-service-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, name))
    s3.put_public_access_block(
        Bucket=name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_encryption(
        Bucket=name,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
    )
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _entries(ctx, bucket: str, **kwargs) -> list[tuple]:
    """Every version then every delete marker, as (kind, key, version_id, is_latest), in S3's order.

    The lists are not merged: LastModified has one-second resolution, so a time order is ill-defined.
    """
    out: list[tuple] = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket, **kwargs):
        out += [("version", v["Key"], v["VersionId"], v["IsLatest"]) for v in page.get("Versions") or []]
        out += [("marker", d["Key"], d["VersionId"], d["IsLatest"]) for d in page.get("DeleteMarkers") or []]
    return out


def _purge(ctx, bucket: str) -> int:
    """Delete every version and delete marker, 1000 per call; return how many were deleted."""
    s3 = ctx.client("s3")
    n = 0
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        for i in range(0, len(objs), 1000):
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs[i:i + 1000], "Quiet": True}).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        n += len(objs)
    return n


def _drop_bucket(ctx, bucket: str) -> None:
    """The cleanup: purge every version, then delete the bucket. A bucket already gone is fine."""
    from botocore.exceptions import ClientError

    try:
        _purge(ctx, bucket)
        ctx.client("s3").delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple[str, int]:
    """(error code, HTTP status) of a call that must FAIL; a success is a mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError("expected the call to be rejected, but it succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
