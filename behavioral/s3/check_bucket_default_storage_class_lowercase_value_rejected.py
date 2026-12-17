"""bucket-default-storage-class-lowercase-value-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-default-storage-class-lowercase-value-rejected"
GROUP = "bucket-default-storage-class"
SERVICES = ["s3"]

_REFUSAL = (
    "MalformedXML",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless it names a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _set_default(s3, bucket: str, value: str) -> None:
    s3.put_bucket_default_storage_class(
        Bucket=bucket, DefaultStorageClassConfiguration={"DefaultStorageClass": value}
    )


def _read_default(s3, bucket: str) -> str:
    out = s3.get_bucket_default_storage_class(Bucket=bucket)
    return out["DefaultStorageClassConfiguration"]["DefaultStorageClass"]


def _write_and_classify(ctx, s3, bucket: str, key: str) -> str:
    """Write ``key`` with no storage class header and return the class S3 stored it in."""
    s3.put_object(Bucket=bucket, Key=key, Body=key.encode())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))
    # HeadObject omits x-amz-storage-class for an object stored as STANDARD.
    return s3.head_object(Bucket=bucket, Key=key).get("StorageClass", "STANDARD")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """The bucket default storage class matches its values case-sensitively: a lowercase 'standard'
    is refused, the stored default and new writes' class do not move, and 'STANDARD' then applies.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketDefaultStorageClass.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dsccase-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    _set_default(s3, bucket, "INTELLIGENT_TIERING")
    assert _read_default(s3, bucket) == "INTELLIGENT_TIERING", "the uppercase value did not read back"

    got = _refused(lambda: _set_default(s3, bucket, "standard"))
    assert got == _REFUSAL, f"a lowercase 'standard' default answered {got!r}, expected {_REFUSAL!r}"

    kept = _read_default(s3, bucket)
    assert kept == "INTELLIGENT_TIERING", f"after the refusal the default read {kept!r}"
    landed = _write_and_classify(ctx, s3, bucket, "after-refusal.txt")
    assert landed == "INTELLIGENT_TIERING", (
        f"an object written after the refused change was stored as {landed!r}"
    )

    _set_default(s3, bucket, "STANDARD")
    restored = _read_default(s3, bucket)
    assert restored == "STANDARD", f"the uppercase STANDARD default read back as {restored!r}"
    later = _write_and_classify(ctx, s3, bucket, "after-standard.txt")
    assert later == "STANDARD", f"an object written after STANDARD was set was stored as {later!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
