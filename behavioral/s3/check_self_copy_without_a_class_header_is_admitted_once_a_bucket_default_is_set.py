"""self-copy-without-a-class-header-is-admitted-once-a-bucket-default-is-set."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "self-copy-without-a-class-header-is-admitted-once-a-bucket-default-is-set"
GROUP = "bucket-default-storage-class"
SERVICES = ["s3"]

_ILLEGAL_SELF_COPY = (
    "InvalidRequest",
    "This copy request is illegal because it is trying to copy an object to itself without "
    "changing the object's metadata, storage class, website redirect location or encryption "
    "attributes.",
)
_KEY = "archive/statement-07.txt"
_BODY = b"opening balance 120\nclosing balance 95\n"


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


def _bucket_with_object(ctx, s3, prefix: str) -> str:
    """A tagged bucket of this check's own holding ``_KEY``, both deleted at the end."""
    bucket = ctx.unique_name(prefix)
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_KEY), "NoSuchBucket"))
    return bucket


def _state(s3, bucket: str) -> tuple:
    """``(storage class, ETag)`` as HeadObject reports them for ``_KEY``."""
    head = s3.head_object(Bucket=bucket, Key=_KEY)
    # HeadObject omits x-amz-storage-class for an object stored as STANDARD.
    return head.get("StorageClass", "STANDARD"), head["ETag"]


def _set_default(s3, bucket: str, value: str) -> None:
    s3.put_bucket_default_storage_class(
        Bucket=bucket, DefaultStorageClassConfiguration={"DefaultStorageClass": value}
    )


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A self-copy with no class header, refused in a bucket never given a default, is admitted
    once one is set: it moves a STANDARD object into INTELLIGENT_TIERING, back, and repeats under STANDARD.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-default-storage-class.html
    """
    s3 = ctx.client("s3")

    plain = _bucket_with_object(ctx, s3, "sim2real-dscplain-")
    plain_before = _state(s3, plain)
    got = _refused(lambda: s3.copy_object(
        Bucket=plain, Key=_KEY, CopySource={"Bucket": plain, "Key": _KEY}
    ))
    assert got == _ILLEGAL_SELF_COPY, (
        f"a self-copy in a bucket with no default configured answered {got!r}"
    )
    assert _state(s3, plain) == plain_before, "the refused self-copy changed the object"

    tiered = _bucket_with_object(ctx, s3, "sim2real-dscself-")
    source = {"Bucket": tiered, "Key": _KEY}
    first_class, first_etag = _state(s3, tiered)
    assert first_class == "STANDARD", f"the object written first is stored as {first_class!r}"

    _set_default(s3, tiered, "INTELLIGENT_TIERING")
    s3.copy_object(Bucket=tiered, Key=_KEY, CopySource=source)
    moved = _state(s3, tiered)
    assert moved == ("INTELLIGENT_TIERING", first_etag), (
        f"a self-copy under an INTELLIGENT_TIERING default left the object as {moved[0]!r}, "
        f"ETag same={moved[1] == first_etag}"
    )

    _set_default(s3, tiered, "STANDARD")
    s3.copy_object(Bucket=tiered, Key=_KEY, CopySource=source)
    back = _state(s3, tiered)
    assert back == ("STANDARD", first_etag), (
        f"a self-copy under a STANDARD default left the object as {back[0]!r}, "
        f"ETag same={back[1] == first_etag}"
    )

    repeat = s3.copy_object(Bucket=tiered, Key=_KEY, CopySource=source)
    assert repeat["CopyObjectResult"]["ETag"] == first_etag, (
        "repeating the self-copy under a STANDARD default answered a different ETag"
    )
    final = _state(s3, tiered)
    assert final == ("STANDARD", first_etag), (
        f"repeating the self-copy left the object as {final[0]!r}, ETag same={final[1] == first_etag}"
    )
    read = s3.get_object(Bucket=tiered, Key=_KEY)["Body"].read()
    assert read == _BODY, f"the copied object read back {read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
