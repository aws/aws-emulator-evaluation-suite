"""head-object-etag-is-the-quoted-body-md5-and-drives-conditional-reads."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "head-object-etag-is-the-quoted-body-md5-and-drives-conditional-reads"
GROUP = "etags"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _quoted_md5(body: bytes) -> str:
    return '"' + hashlib.md5(body).hexdigest() + '"'


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """HeadObject's ETag for a plain PutObject is the body's MD5 hex inside double quotes, the same
    string GetObject and ListObjectsV2 carry, and that quoted value gates If-Match/If-None-Match.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-etagq-")
    key = "reports/daily.csv"
    first = f"day,total\n{bucket},17\n".encode()
    second = f"day,total\n{bucket},18\n".encode()

    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    put = s3.put_object(Bucket=bucket, Key=key, Body=first)
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket")
    )
    want = _quoted_md5(first)
    assert put["ETag"] == want, f"PutObject ETag {put['ETag']!r}, expected {want!r}"

    head = s3.head_object(Bucket=bucket, Key=key)
    raw = head["ResponseMetadata"]["HTTPHeaders"].get("etag")
    assert raw == want, f"HeadObject ETag header {raw!r}, expected the quoted MD5 {want!r}"
    assert head["ETag"] == want, f"HeadObject ETag {head['ETag']!r}, expected {want!r}"

    got = s3.get_object(Bucket=bucket, Key=key)
    body = got["Body"].read()
    assert body == first, f"GetObject returned {len(body)} bytes not matching the upload"
    assert got["ETag"] == head["ETag"], (
        f"GetObject ETag {got['ETag']!r} differs from HeadObject's {head['ETag']!r}"
    )

    listed = [
        o["ETag"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for o in page.get("Contents", [])
        if o["Key"] == key
    ]
    assert listed == [want], f"ListObjectsV2 carried ETags {listed!r}, expected [{want!r}]"

    # The quoted ETag is the conditional token: If-Match passes, If-None-Match answers 304.
    matched = s3.head_object(Bucket=bucket, Key=key, IfMatch=want)
    assert matched["ContentLength"] == len(first), f"If-Match head gave {matched!r}"
    unchanged = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key, IfNoneMatch=want))
    assert unchanged == ("304", "Not Modified"), (
        f"If-None-Match with the current quoted ETag gave {unchanged!r}"
    )

    # Overwriting moves the ETag to the new body's quoted MD5; the old one now fails If-Match.
    s3.put_object(Bucket=bucket, Key=key, Body=second)
    after = s3.head_object(Bucket=bucket, Key=key)
    assert after["ETag"] == _quoted_md5(second), (
        f"after overwrite HeadObject ETag {after['ETag']!r}, expected {_quoted_md5(second)!r}"
    )
    stale = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key, IfMatch=want))
    assert stale == ("412", "Precondition Failed"), (
        f"If-Match with the superseded ETag gave {stale!r}"
    )
    assert s3.get_object(Bucket=bucket, Key=key)["Body"].read() == second, (
        "GetObject after the overwrite did not serve the second body"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
