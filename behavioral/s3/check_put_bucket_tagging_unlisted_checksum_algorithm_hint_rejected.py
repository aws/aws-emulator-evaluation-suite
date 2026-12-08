"""put-bucket-tagging-unlisted-checksum-algorithm-hint-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-tagging-unlisted-checksum-algorithm-hint-rejected"
GROUP = "checksum-algorithm-hint"
SERVICES = ["s3"]

_ALGO = "x-amz-sdk-checksum-algorithm"
_TAGGING_EVENT = "s3.PutBucketTagging"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejected(fn) -> tuple[int, str, str]:
    """The (status, code, message) that refuses ``fn``; raises when ``fn`` is accepted."""
    try:
        out = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], error["Code"], error.get("Message", "")
    raise AssertionError(f"the call should have been refused; it returned {out!r}")


def _tag_bucket(s3, bucket: str, tag_set: list, algorithm: str, outgoing: list) -> None:
    """PutBucketTagging carrying a CRC32 checksum, its algorithm header replaced by ``algorithm``."""

    def swap(request, **_):
        del request.headers[_ALGO]
        request.headers[_ALGO] = algorithm

    def capture(request, **_):
        name = request.headers.get(_ALGO)
        outgoing.append(
            (name.decode() if isinstance(name, bytes) else name,
             request.headers.get("x-amz-checksum-crc32") is not None)
        )

    s3.meta.events.register(f"before-sign.{_TAGGING_EVENT}", swap)
    s3.meta.events.register(f"before-send.{_TAGGING_EVENT}", capture)
    try:
        s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag_set}, ChecksumAlgorithm="CRC32")
    finally:
        s3.meta.events.unregister(f"before-sign.{_TAGGING_EVENT}", swap)
        s3.meta.events.unregister(f"before-send.{_TAGGING_EVENT}", capture)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketTagging whose checksum algorithm header is not a supported algorithm is refused with
    a valid CRC32 beside it and adds no tags; the same tag set sent as CRC32 is stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketTagging.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-s3tka-")
    request = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    untagged = (404, "NoSuchTagSet", "The TagSet does not exist")
    got = _rejected(lambda: s3.get_bucket_tagging(Bucket=bucket))
    assert got == untagged, f"a new bucket's tagging read answered {got!r}"

    tag_set = [{"Key": "sim2real", "Value": CHECK}, {"Key": "tier", "Value": "archive"}]
    outgoing: list = []
    got = _rejected(lambda: _tag_bucket(s3, bucket, tag_set, "CRC128", outgoing))
    assert outgoing == [("CRC128", True)], f"the tagging write went out as {outgoing!r}"
    assert got == (400, "InvalidRequest", "Value for x-amz-sdk-checksum-algorithm header is invalid."), (
        f"an unsupported checksum algorithm on PutBucketTagging answered {got!r}"
    )
    got = _rejected(lambda: s3.get_bucket_tagging(Bucket=bucket))
    assert got == untagged, f"the tagging read after the refusal answered {got!r}"

    outgoing.clear()
    _tag_bucket(s3, bucket, tag_set, "CRC32", outgoing)
    assert outgoing == [("CRC32", True)], f"the tagging write went out as {outgoing!r}"
    stored = sorted(s3.get_bucket_tagging(Bucket=bucket)["TagSet"], key=lambda t: t["Key"])
    assert stored == tag_set, f"after the CRC32 write the bucket's tag set is {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
