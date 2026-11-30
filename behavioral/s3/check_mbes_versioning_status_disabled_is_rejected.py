"""mbes-versioning-status-disabled-is-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mbes-versioning-status-disabled-is-rejected"
GROUP = "versioned-delete"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Status "Disabled" is MalformedXML whether the bucket is Enabled or Suspended: an absolute
    enum constraint, not a rule relative to the current state. Suspended, and a return to Enabled
    from it, are the only legal transitions and both round-trip.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "backup")

    code, status, message = _error(lambda: s3.put_bucket_versioning(
        Bucket=bucket, VersioningConfiguration={"Status": "Disabled"}))
    assert (code, status) == ("MalformedXML", 400), f"Status 'Disabled' must be MalformedXML/400; got {code!r}/{status}"
    assert message == _MALFORMED_XML_MESSAGE, f"MalformedXML must carry S3's own message; got {message!r}"
    assert s3.get_bucket_versioning(Bucket=bucket).get("Status") == "Enabled", (
        "the rejected call must leave versioning Enabled"
    )

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Suspended"})
    assert s3.get_bucket_versioning(Bucket=bucket).get("Status") == "Suspended", (
        "positive control: Suspended must be accepted"
    )

    code2, status2, _ = _error(lambda: s3.put_bucket_versioning(
        Bucket=bucket, VersioningConfiguration={"Status": "Disabled"}))
    assert (code2, status2) == ("MalformedXML", 400), (
        f"Status 'Disabled' must still be rejected from Suspended; got {code2!r}/{status2}"
    )
    assert s3.get_bucket_versioning(Bucket=bucket).get("Status") == "Suspended", (
        "the rejected call from Suspended must leave versioning Suspended"
    )

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    assert s3.get_bucket_versioning(Bucket=bucket).get("Status") == "Enabled", (
        "Suspended must round-trip back to Enabled"
    )


_MALFORMED_XML_MESSAGE = (
    "The XML you provided was not well-formed or did not validate against our published schema"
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
        # us-east-1 is S3's default region: CreateBucket rejects an explicit LocationConstraint
        # there, so it must be omitted rather than passed.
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
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Message"],
        )
    raise AssertionError("expected the call to be rejected, but it succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
