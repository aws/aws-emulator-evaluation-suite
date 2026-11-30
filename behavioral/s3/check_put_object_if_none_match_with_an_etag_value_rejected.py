"""put-object-if-none-match-with-an-etag-value-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-if-none-match-with-an-etag-value-rejected"
GROUP = "conditional-writes"
SERVICES = ["s3"]

_ORIGINAL = b"original body that a refused write must leave in place"
_REPLACEMENT = b"replacement body sent under an If-None-Match ETag"


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket; a missing bucket counts as gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn):
    """``(status, code, message, header)`` of the error ``fn`` raises; success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            err.get("Code"),
            err.get("Message"),
            err.get("Header"),
        )
    raise AssertionError(f"expected the write to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutObject's If-None-Match accepts only "*": an ETag value there is refused as unimplemented
    and the stored bytes stay, while "*" on a fresh key writes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-inmv-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    key = "guarded/object.txt"

    # Positive control: the one value the header supports writes a key that does not exist yet.
    etag = s3.put_object(Bucket=bucket, Key=key, Body=_ORIGINAL, IfNoneMatch="*")["ETag"]
    stored = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert stored == _ORIGINAL, f"the If-None-Match '*' write stored {stored!r}"

    got = _refusal(lambda: s3.put_object(Bucket=bucket, Key=key, Body=_REPLACEMENT, IfNoneMatch=etag))
    want = (
        501,
        "NotImplemented",
        "A header you provided implies functionality that is not implemented",
        "If-None-Match",
    )
    assert got == want, f"PutObject with If-None-Match set to an ETag answered {got!r}, expected {want!r}"

    after = s3.get_object(Bucket=bucket, Key=key)
    after_body = after["Body"].read()
    assert after_body == _ORIGINAL and after["ETag"] == etag, (
        f"the refused write changed the object: body {after_body!r}, ETag match "
        f"{after['ETag'] == etag}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
