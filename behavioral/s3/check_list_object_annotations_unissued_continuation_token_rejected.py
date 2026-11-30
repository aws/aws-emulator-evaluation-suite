"""list-object-annotations-unissued-continuation-token-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-object-annotations-unissued-continuation-token-rejected"
GROUP = "object_annotations"
SERVICES = ["s3"]

_KEY = "notes/minutes.txt"
_FORGED = "c29tZS1vdGhlci1wYWdl"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListObjectAnnotations pages one annotation at a time through the token it issues, and
    refuses a continuation token it never issued, while the issued token still pages.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-anntok-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"agenda: budget")
    for name, payload in (("attendee", b"ops"), ("decision", b"approved")):
        s3.put_object_annotation(
            Bucket=bucket, Key=_KEY, AnnotationName=name, AnnotationPayload=payload
        )

    first = s3.list_object_annotations(Bucket=bucket, Key=_KEY, MaxAnnotationResults=1)
    first_names = [a["AnnotationName"] for a in first.get("Annotations", [])]
    assert len(first_names) == 1, f"a page size of 1 returned {first_names!r}"
    token = first.get("NextContinuationToken")
    assert isinstance(token, str) and token, (
        f"a first page of one of two annotations carried no string continuation token: {first!r}"
    )

    got = _refusal(lambda: s3.list_object_annotations(
        Bucket=bucket, Key=_KEY, MaxAnnotationResults=1, ContinuationToken=_FORGED,
    ))
    assert got == ("InvalidArgument", "The continuation token provided is incorrect"), (
        f"an unissued continuation token answered {got!r}"
    )

    second = s3.list_object_annotations(
        Bucket=bucket, Key=_KEY, MaxAnnotationResults=1, ContinuationToken=token
    )
    second_names = [a["AnnotationName"] for a in second.get("Annotations", [])]
    assert sorted(first_names + second_names) == ["attendee", "decision"], (
        f"the two pages listed {first_names!r} then {second_names!r}"
    )
    assert not second.get("NextContinuationToken"), (
        f"the last page still carried a continuation token: {second!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
