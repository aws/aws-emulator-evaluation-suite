"""update-object-encryption-behind-a-delete-marker-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-behind-a-delete-marker-rejected"
GROUP = "object-encryption"
SERVICES = ["s3"]

_MARKER_REFUSAL = ("InvalidRequest", "Unencrypted source objects are not supported.")


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _cmk(ctx, kms) -> str:
    """The check's own SSE-KMS key; deletion is scheduled after every version using it is gone."""
    arn = kms.create_key(
        Description="sim2real key for re-encrypting a noncurrent version",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda: _schedule_key_deletion(kms, KeyId=arn, PendingWindowInDays=7))
    return arn


def _wipe(s3, bucket: str) -> None:
    """Delete all versions and delete markers, then the bucket; NoSuchBucket alone means gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            ids = [{"Key": e["Key"], "VersionId": e["VersionId"]}
                   for e in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if ids:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": ids, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
        # The key is scheduled for deletion next, so wait until the bucket is really gone.
        s3.get_waiter("bucket_not_exists").wait(
            Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _rejection(call) -> tuple:
    """(code, message) of the error; raises when ``call`` succeeds instead."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the request succeeded although AWS refuses it: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With a delete marker as the current version, a versionless UpdateObjectEncryption is refused
    and changes nothing; naming the noncurrent version re-encrypts it and the marker stays current.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/update-sse-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    cmk = _cmk(ctx, kms)

    bucket = ctx.unique_name("sim2real-uoe-mark-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    _on_cleanup(ctx, lambda: _wipe(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "shadowed.txt"
    body = b"hidden behind a marker"
    version = s3.put_object(Bucket=bucket, Key=key, Body=body)["VersionId"]
    marker = s3.delete_object(Bucket=bucket, Key=key)
    assert marker.get("DeleteMarker") is True, f"the delete did not create a marker: {marker!r}"
    encryption = {"SSEKMS": {"KMSKeyArn": cmk}}

    got = _rejection(lambda: s3.update_object_encryption(
        Bucket=bucket, Key=key, ObjectEncryption=encryption))
    assert got == _MARKER_REFUSAL, (
        f"a key whose current version is a delete marker: expected {_MARKER_REFUSAL!r}, got {got!r}"
    )
    untouched = s3.head_object(Bucket=bucket, Key=key, VersionId=version)
    assert untouched.get("ServerSideEncryption") == "AES256", (
        f"the refused request changed the noncurrent version to "
        f"{untouched.get('ServerSideEncryption')!r}"
    )

    # The legal neighbour: the same request naming the noncurrent version is accepted.
    s3.update_object_encryption(Bucket=bucket, Key=key, VersionId=version,
                                ObjectEncryption=encryption)
    moved = s3.head_object(Bucket=bucket, Key=key, VersionId=version)
    assert moved.get("ServerSideEncryption") == "aws:kms", (
        f"the named version reports {moved.get('ServerSideEncryption')!r}, expected aws:kms"
    )
    assert moved.get("SSEKMSKeyId") == cmk, "the named version is not on the requested key"
    read = s3.get_object(Bucket=bucket, Key=key, VersionId=version)["Body"].read()
    assert read == body, f"the re-encrypted version reads back {read!r}, expected {body!r}"

    # Re-encryption wrote no new version: the marker is still the latest, over the one version.
    listing = s3.list_object_versions(Bucket=bucket, Prefix=key)
    latest_markers = [m["VersionId"] for m in listing.get("DeleteMarkers", []) if m["IsLatest"]]
    versions = [v["VersionId"] for v in listing.get("Versions", [])]
    assert latest_markers == [marker["VersionId"]], (
        f"expected the original marker to stay latest; latest markers: {len(latest_markers)}, "
        f"original among them: {marker['VersionId'] in latest_markers}"
    )
    assert versions == [version], f"expected one object version, the listing holds {len(versions)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
