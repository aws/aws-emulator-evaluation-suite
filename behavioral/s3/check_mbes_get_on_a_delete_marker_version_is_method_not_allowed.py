"""mbes-get-on-a-delete-marker-version-is-method-not-allowed."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mbes-get-on-a-delete-marker-version-is-method-not-allowed"
GROUP = "versioned-delete"
SERVICES = ["s3"]

_FILE1 = b"sample content 1"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetObject on a delete marker's version id is 405 MethodNotAllowed, not NoSuchKey.

    The error body names the refused Method and the ResourceType DeleteMarker, which the key-level
    404 does not carry; the noncurrent data version beneath the marker still reads by its own id.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "analytics")
    service = bucket.split("-service-", 1)[0]
    key = f"{service}-file1.txt"
    vid = s3.put_object(Bucket=bucket, Key=key, Body=_FILE1)["VersionId"]
    marker = s3.delete_object(Bucket=bucket, Key=key)
    assert marker.get("DeleteMarker") is True and marker.get("VersionId"), (
        f"a plain delete must return the new marker's version id; got {marker!r}"
    )

    # Positive control: the data version below the marker still reads.
    got = s3.get_object(Bucket=bucket, Key=key, VersionId=vid)
    assert got["Body"].read() == _FILE1, "the noncurrent version must still read back by id"

    code, status, message = _error(lambda: s3.get_object(Bucket=bucket, Key=key))
    assert (code, status, message) == ("NoSuchKey", 404, "The specified key does not exist."), (
        f"the key itself must read NoSuchKey/404 'The specified key does not exist.'; "
        f"got {code!r}/{status}/{message!r}"
    )

    try:
        s3.get_object(Bucket=bucket, Key=key, VersionId=marker["VersionId"])
        raise AssertionError("GetObject on a delete marker's version id must be rejected")
    except ClientError as exc:
        err = exc.response["Error"]
        status_code = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        assert (err["Code"], status_code, err.get("Message")) == (
            "MethodNotAllowed", 405, "The specified method is not allowed against this resource.",
        ), (
            f"a GET on a marker's version id is MethodNotAllowed/405 'The specified method is not "
            f"allowed against this resource.'; got {err['Code']!r}/{status_code}/{err.get('Message')!r}"
        )
        assert err.get("ResourceType") == "DeleteMarker", (
            f"the error must name the resource type DeleteMarker; got {err.get('ResourceType')!r}"
        )
        assert err.get("Method") == "GET", (
            f"the error must name the refused method GET; got {err.get('Method')!r}"
        )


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


def _error(fn) -> tuple[str, int, str]:
    """(error code, HTTP status, message) of a call that must FAIL; a success is a mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message")
    raise AssertionError("expected the call to be rejected, but it succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
