"""annotation-stale-if-match-rejected-before-the-annotation-name-is-resolved."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-stale-if-match-rejected-before-the-annotation-name-is-resolved"
GROUP = "conditional-write"
SERVICES = ["s3"]

_PRECONDITION = ("PreconditionFailed", "At least one of the pre-conditions you specified did not hold")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo, *absent_codes: str):
    """A cleanup running ``undo``; only the named not-found codes are swallowed."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _run


def _payload(s3, bucket: str, key: str, name: str) -> bytes:
    return s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName=name)["AnnotationPayload"].read()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A stale ObjectIfMatch is refused whether the annotation exists or not: rewriting one keeps
    its payload, and deleting a name never written is refused, while the current ETag succeeds.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjectAnnotation.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-annstale-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    config = {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}} if ctx.region != "us-east-1" else {}
    s3.create_bucket(Bucket=bucket, **config)
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    key = "tickets/ticket-4411.json"
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey", "NoSuchBucket"))
    stale = s3.put_object(Bucket=bucket, Key=key, Body=b'{"ticket": 4411, "state": "new"}')["ETag"]
    current = s3.put_object(Bucket=bucket, Key=key, Body=b'{"ticket": 4411, "state": "triaged"}')["ETag"]
    assert stale != current, f"rewriting the object kept its ETag {current!r}"

    s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="status", AnnotationPayload=b"open", ObjectIfMatch=current)

    rewrite = _refusal(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="status", AnnotationPayload=b"closed", ObjectIfMatch=stale))
    assert rewrite == _PRECONDITION, f"rewriting an existing annotation with a stale ETag gave {rewrite!r}"
    kept = _payload(s3, bucket, key, "status")
    assert kept == b"open", f"the refused rewrite changed the payload to {kept!r}"

    absent = _refusal(lambda: s3.delete_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="assignee", ObjectIfMatch=stale))
    assert absent == _PRECONDITION, (
        f"deleting a never-written annotation with a stale ETag should fail its precondition, got {absent!r}"
    )

    # The legal neighbour: the same delete with the current ETag is accepted for an absent name.
    s3.delete_object_annotation(Bucket=bucket, Key=key, AnnotationName="assignee", ObjectIfMatch=current)
    names = [a["AnnotationName"] for a in s3.list_object_annotations(Bucket=bucket, Key=key)["Annotations"]]
    assert names == ["status"], f"the object should carry only 'status', it lists {names!r}"

    s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="status", AnnotationPayload=b"closed", ObjectIfMatch=current)
    rewritten = _payload(s3, bucket, key, "status")
    assert rewritten == b"closed", f"a rewrite with the current ETag should read 'closed', got {rewritten!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
