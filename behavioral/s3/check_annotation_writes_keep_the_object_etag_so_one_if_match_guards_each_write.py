"""annotation-writes-keep-the-object-etag-so-one-if-match-guards-each-write."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-writes-keep-the-object-etag-so-one-if-match-guards-each-write"
GROUP = "conditional-write"
SERVICES = ["s3"]

_BODY = b"invoice 2207: 3 items, total 41.90"


def _gone_ok(undo, *absent_codes: str):
    """A cleanup running ``undo``; only the named not-found codes are swallowed."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _run


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Writing, rewriting and deleting annotations leaves the object's ETag, size and bytes as
    they were, so the ETag read once still satisfies ObjectIfMatch on every write.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-annetag-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    config = {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}} if ctx.region != "us-east-1" else {}
    s3.create_bucket(Bucket=bucket, **config)
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    key = "billing/invoice-2207.txt"
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey", "NoSuchBucket"))
    etag = s3.put_object(Bucket=bucket, Key=key, Body=_BODY)["ETag"]
    before = s3.head_object(Bucket=bucket, Key=key)
    assert before["ETag"] == etag, f"HeadObject reports {before['ETag']!r}, PutObject returned {etag!r}"

    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="approver",
                             AnnotationPayload=b"finance-desk", ObjectIfMatch=etag)
    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="cost-center",
                             AnnotationPayload=b"cc-118", ObjectIfMatch=etag)
    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="approver",
                             AnnotationPayload=b"finance-desk, countersigned", ObjectIfMatch=etag)
    s3.delete_object_annotation(Bucket=bucket, Key=key, AnnotationName="cost-center", ObjectIfMatch=etag)

    after = s3.head_object(Bucket=bucket, Key=key)
    assert after["ETag"] == etag, f"annotation writes moved the object ETag from {etag!r} to {after['ETag']!r}"
    assert after["ContentLength"] == len(_BODY), (
        f"the object should stay {len(_BODY)} bytes, HeadObject reports {after['ContentLength']!r}"
    )
    data = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert data == _BODY, f"annotation writes changed the object bytes to {data!r}"

    listing = s3.list_object_annotations(Bucket=bucket, Key=key)
    names = sorted(a["AnnotationName"] for a in listing["Annotations"])
    assert names == ["approver"], f"after deleting 'cost-center' the object lists {names!r}"
    final = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="approver")["AnnotationPayload"].read()
    assert final == b"finance-desk, countersigned", f"the rewritten annotation reads back as {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
