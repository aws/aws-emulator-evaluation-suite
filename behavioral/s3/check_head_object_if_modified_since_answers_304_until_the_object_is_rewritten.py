"""head-object-if-modified-since-answers-304-until-the-object-is-rewritten."""

from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "head-object-if-modified-since-answers-304-until-the-object-is-rewritten"
GROUP = "conditional"
SERVICES = ["s3"]


def _gone(fn, *codes: str):
    """Run ``fn`` as teardown; only the named not-found codes mean it is already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _empty_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _not_modified(fn) -> tuple:
    """(code, status) of the error a HEAD raises; an answer with a body of headers fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(
        f"HeadObject answered {out['ResponseMetadata']['HTTPStatusCode']} with ETag {out.get('ETag')!r}, "
        "expected 304 Not Modified"
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """HeadObject with If-Modified-Since answers 304 at or after LastModified and 200 before it, a
    rewrite flips the old date to 200, and a false If-None-Match beside a true date still answers 304.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-ims-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone(lambda: _empty_and_drop(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "site/index.html"
    s3.put_object(Bucket=bucket, Key=key, Body=b"<p>first edition</p>", ContentType="text/html")
    first = s3.head_object(Bucket=bucket, Key=key)
    stamp, etag = first["LastModified"], first["ETag"]
    earlier = stamp - datetime.timedelta(days=1)

    got = _not_modified(lambda: s3.head_object(Bucket=bucket, Key=key, IfModifiedSince=stamp))
    assert got == ("304", 304), f"If-Modified-Since equal to LastModified: expected ('304', 304), got {got!r}"

    fresh = s3.head_object(Bucket=bucket, Key=key, IfModifiedSince=earlier)
    seen = (fresh["ResponseMetadata"]["HTTPStatusCode"], fresh["ETag"], fresh["ContentLength"])
    assert seen == (200, etag, 20), f"If-Modified-Since a day earlier: expected {(200, etag, 20)!r}, got {seen!r}"

    # The documented precedence: If-None-Match false and If-Modified-Since true answers 304.
    got = _not_modified(
        lambda: s3.head_object(Bucket=bucket, Key=key, IfNoneMatch=etag, IfModifiedSince=earlier)
    )
    assert got == ("304", 304), f"If-None-Match on the current ETag with an earlier date: got {got!r}"

    # fixed-wait: LastModified has one-second resolution, so the rewrite must land in a later second,
    # and a date one second after LastModified must already be in the past.
    time.sleep(1.5)
    later = stamp + datetime.timedelta(seconds=1)
    got = _not_modified(lambda: s3.head_object(Bucket=bucket, Key=key, IfModifiedSince=later))
    assert got == ("304", 304), f"If-Modified-Since a second after LastModified: expected ('304', 304), got {got!r}"

    s3.put_object(Bucket=bucket, Key=key, Body=b"<p>second edition, longer</p>", ContentType="text/html")
    second = s3.head_object(Bucket=bucket, Key=key)
    assert second["LastModified"] > stamp and second["ETag"] != etag, (
        f"after the rewrite LastModified {second['LastModified']!r} (was {stamp!r}), "
        f"ETag {second['ETag']!r} (was {etag!r})"
    )

    changed = s3.head_object(Bucket=bucket, Key=key, IfModifiedSince=stamp)
    seen = (changed["ResponseMetadata"]["HTTPStatusCode"], changed["ETag"], changed["ContentLength"])
    want = (200, second["ETag"], 29)
    assert seen == want, f"the first LastModified after the rewrite: expected {want!r}, got {seen!r}"

    got = _not_modified(
        lambda: s3.head_object(Bucket=bucket, Key=key, IfModifiedSince=second["LastModified"])
    )
    assert got == ("304", 304), f"If-Modified-Since equal to the new LastModified: got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
