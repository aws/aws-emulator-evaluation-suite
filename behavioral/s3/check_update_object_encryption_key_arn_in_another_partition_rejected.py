"""update-object-encryption-key-arn-in-another-partition-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-key-arn-in-another-partition-rejected"
GROUP = "object-encryption"
SERVICES = ["s3"]

# A partition the commercial Regions never serve; it is written only into a refused ARN.
_OTHER_PARTITION = "aws-cn"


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


def _cleanup_for(action, *absent: str):
    """Run ``action`` at cleanup; any error but the named not-found codes propagates."""

    def go() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _expect_refusal(op):
    """The status, code and message ``op`` is refused with; an accepted ``op`` fails the check."""
    try:
        reply = op()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"].get("Code"),
            exc.response["Error"].get("Message"),
        )
    raise AssertionError(f"UpdateObjectEncryption accepted a key ARN in another partition: {reply!r}")


def _purge_versions(s3, bucket: str, key: str) -> None:
    """Delete every version of ``key`` so the versioned bucket can be removed."""
    listing = s3.list_object_versions(Bucket=bucket, Prefix=key)
    for v in listing.get("Versions", []) + listing.get("DeleteMarkers", []):
        s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.get_waiter("object_not_exists").wait(
        Bucket=bucket, Key=key, WaiterConfig={"Delay": 1, "MaxAttempts": 30}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A key ARN rewritten into another partition is refused as KMS NotFound, leaving the version's
    SSE-S3 encryption as it was; the key's real ARN re-encrypts that same version in place.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UpdateObjectEncryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    meta = kms.create_key(
        Description="sim2real partition refusal key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    real_arn = meta["Arn"]
    _on_cleanup(ctx, _cleanup_for(
        lambda: _schedule_key_deletion(kms, KeyId=real_arn, PendingWindowInDays=7), "NotFoundException"
    ))

    bucket = ctx.unique_name("sim2real-uoe-partition-")
    req = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    _on_cleanup(ctx, _cleanup_for(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    name = "archive/manifest.csv"
    content = b"id,label\n1,first\n2,second\n"
    version = s3.put_object(Bucket=bucket, Key=name, Body=content)["VersionId"]
    _on_cleanup(ctx, _cleanup_for(lambda: _purge_versions(s3, bucket, name), "NoSuchBucket"))

    pieces = real_arn.split(":")
    assert pieces[1] != _OTHER_PARTITION, f"the key already lives in partition {pieces[1]!r}"
    pieces[1] = _OTHER_PARTITION
    foreign_arn = ":".join(pieces)

    seen = _expect_refusal(lambda: s3.update_object_encryption(
        Bucket=bucket, Key=name, VersionId=version,
        ObjectEncryption={"SSEKMS": {"KMSKeyArn": foreign_arn}},
    ))
    assert seen == (400, "KMS.NotFoundException", f"Invalid arn {_OTHER_PARTITION}"), (
        f"a key ARN in partition {_OTHER_PARTITION!r} was answered {seen!r}"
    )

    held = s3.head_object(Bucket=bucket, Key=name, VersionId=version)
    assert (held.get("ServerSideEncryption"), held.get("SSEKMSKeyId")) == ("AES256", None), (
        f"the refused update left the version with encryption {held.get('ServerSideEncryption')!r}"
    )

    s3.update_object_encryption(
        Bucket=bucket, Key=name, VersionId=version,
        ObjectEncryption={"SSEKMS": {"KMSKeyArn": real_arn}},
    )
    listing = s3.list_object_versions(Bucket=bucket, Prefix=name)
    ids = [v["VersionId"] for v in listing.get("Versions", [])]
    assert ids == [version], f"re-encryption changed the version list to {len(ids)} version(s)"
    served = s3.get_object(Bucket=bucket, Key=name, VersionId=version)
    assert served.get("ServerSideEncryption") == "aws:kms", (
        f"the version is served with {served.get('ServerSideEncryption')!r} after the valid update"
    )
    assert served.get("SSEKMSKeyId") == real_arn, (
        "the version is served under a key other than the one the valid update named"
    )
    got = served["Body"].read()
    assert got == content, f"the version reads back {got!r}, expected {content!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
