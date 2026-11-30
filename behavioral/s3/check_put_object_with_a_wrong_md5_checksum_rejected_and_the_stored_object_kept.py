"""put-object-with-a-wrong-md5-checksum-rejected-and-the-stored-object-kept."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-with-a-wrong-md5-checksum-rejected-and-the-stored-object-kept"
GROUP = "checksums"
SERVICES = ["s3"]

_FIRST = b"inventory snapshot A\nbolts=120\nnuts=340\nwashers=95\n"
_SECOND = b"inventory snapshot B\nbolts=118\nnuts=352\nwashers=101\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message, status) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the write was expected to be refused but succeeded: {result!r}")


def _md5_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.md5(data).digest()).decode()


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-md5bad-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    return name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A PutObject whose x-amz-checksum-md5 does not digest its body is refused with BadDigest, and
    the object already at that key keeps its bytes and checksum; the matching digest is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    key = "stock/current.txt"
    first_md5 = _md5_b64(_FIRST)
    second_md5 = _md5_b64(_SECOND)

    s3.put_object(Bucket=bucket, Key=key, Body=_FIRST, ChecksumMD5=first_md5)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    # The digest of the stored bytes, sent with different bytes: one thing broken.
    got = _refusal(lambda: s3.put_object(Bucket=bucket, Key=key, Body=_SECOND, ChecksumMD5=first_md5))
    want = ("BadDigest", "The MD5 you specified did not match the calculated checksum.", 400)
    assert got == want, f"PutObject with a mismatched MD5 checksum answered {got!r}, expected {want!r}"

    kept = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    kept_body = kept["Body"].read()
    assert (kept_body, kept.get("ChecksumMD5")) == (_FIRST, first_md5), (
        f"after the refused write the key holds {kept_body!r} with ChecksumMD5 "
        f"{kept.get('ChecksumMD5')!r}, expected the first snapshot and {first_md5!r}")

    s3.put_object(Bucket=bucket, Key=key, Body=_SECOND, ChecksumMD5=second_md5)
    now = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    now_body = now["Body"].read()
    assert (now_body, now.get("ChecksumMD5")) == (_SECOND, second_md5), (
        f"the write with the matching digest left {now_body!r} with ChecksumMD5 "
        f"{now.get('ChecksumMD5')!r}, expected the second snapshot and {second_md5!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
