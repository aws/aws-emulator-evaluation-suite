"""mbes-version-id-marker-without-key-marker-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mbes-version-id-marker-without-key-marker-rejected"
GROUP = "versioned-delete"
SERVICES = ["s3"]

_FILE1 = b"sample content 1"
_FILE2 = b"sample content 2"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListObjectVersions rejects an orphaned VersionIdMarker, and does so before bucket existence.

    The pairing check runs even against a bucket that was never created, so a stale marker gets the
    same refusal regardless. The positive control resumes with the SAME version id plus its key.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "logs")
    service = bucket.split("-service-", 1)[0]
    key = f"{service}-file1.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=_FILE1)
    s3.put_object(Bucket=bucket, Key=key, Body=_FILE2)
    first = s3.list_object_versions(Bucket=bucket, MaxKeys=1)
    assert first.get("IsTruncated") is True, f"two versions at MaxKeys=1 must truncate; got {first!r}"
    vid_marker = first["NextVersionIdMarker"]

    def _orphaned_marker_error(target_bucket: str) -> tuple[dict, int]:
        try:
            s3.list_object_versions(Bucket=target_bucket, VersionIdMarker=vid_marker)
            raise AssertionError("a VersionIdMarker without a KeyMarker must be rejected")
        except ClientError as exc:
            return exc.response["Error"], exc.response["ResponseMetadata"]["HTTPStatusCode"]

    want_message = "A version-id marker cannot be specified without a key marker."
    err, status = _orphaned_marker_error(bucket)
    assert (err["Code"], err.get("Message"), status) == ("InvalidArgument", want_message, 400), (
        f"the orphaned marker must be InvalidArgument/400 with the exact message {want_message!r}; "
        f"got {(err['Code'], err.get('Message'), status)!r}"
    )
    assert err.get("ArgumentName") == "version-id-marker", (
        f"the error must name the offending argument; got {err.get('ArgumentName')!r}"
    )

    absent_bucket = ctx.unique_name("sim2real-mbes-absent-")
    err_absent, status_absent = _orphaned_marker_error(absent_bucket)
    assert (err_absent["Code"], status_absent) == ("InvalidArgument", 400), (
        f"marker-pairing validation must run before bucket existence, so a never-created bucket "
        f"still gets InvalidArgument/400 rather than NoSuchBucket/404; got {(err_absent['Code'], status_absent)!r}"
    )
    assert err_absent.get("Message") == err.get("Message") and err_absent.get("ArgumentName") == "version-id-marker", (
        f"the ordering gives the identical refusal regardless of the bucket's existence; "
        f"got {err_absent!r} vs the existing-bucket refusal {err!r}"
    )

    # Positive control: the paired form resumes after the first page.
    rest = s3.list_object_versions(Bucket=bucket, KeyMarker=first["NextKeyMarker"], VersionIdMarker=vid_marker)
    got = [v["VersionId"] for v in rest.get("Versions") or []]
    all_ids = [e[2] for e in _entries(ctx, bucket)]
    assert got == all_ids[1:], f"the resumed page must hold the versions after the marker {all_ids[1:]!r}; got {got!r}"


def _bucket(ctx, label: str, *, versioned: bool = True) -> str:
    """A service bucket: SSE-S3, public access blocked, versioned.

    The purge-and-delete net is registered straight after the create, before any configuration call
    can fail and strand the bucket.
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
    """Every version then every delete marker, as (kind, key, version_id, is_latest).

    Each list keeps the order S3 returned it in (key ascending, newest first). The two lists are
    NOT merged: LastModified has one-second resolution, so a merge by time is not well defined.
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
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs[i:i + 1000], "Quiet": True})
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
