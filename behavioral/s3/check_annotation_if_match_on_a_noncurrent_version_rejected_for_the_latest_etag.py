"""annotation-if-match-on-a-noncurrent-version-rejected-for-the-latest-etag."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-if-match-on-a-noncurrent-version-rejected-for-the-latest-etag"
GROUP = "conditional-write"
SERVICES = ["s3"]

_PRECONDITION = ("PreconditionFailed", "At least one of the pre-conditions you specified did not hold")
_MISSING = ("NoSuchAnnotation", "The specified annotation does not exist.")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _empty_and_drop(s3, bucket: str) -> None:
    """Delete every version and delete marker in the bucket, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """With VersionId naming an older version, ObjectIfMatch must equal that version's ETag: the
    latest version's ETag is refused on Put and Delete, and the older version's ETag is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-annver-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    config = {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}} if ctx.region != "us-east-1" else {}
    s3.create_bucket(Bucket=bucket, **config)
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop(s3, b))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "manuscripts/chapter-03.md"
    older = s3.put_object(Bucket=bucket, Key=key, Body=b"# Chapter 3\nfirst draft")
    newer = s3.put_object(Bucket=bucket, Key=key, Body=b"# Chapter 3\nsecond draft, edited")
    assert older["ETag"] != newer["ETag"], f"two different bodies share the ETag {older['ETag']!r}"
    assert older["VersionId"] != newer["VersionId"], "two writes to a versioned bucket returned one VersionId"

    name = "editor-notes"
    refused = _refusal(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=key, VersionId=older["VersionId"], AnnotationName=name,
        AnnotationPayload=b"tighten the opening", ObjectIfMatch=newer["ETag"]))
    assert refused == _PRECONDITION, f"Put on the older version with the latest ETag gave {refused!r}"
    listed = s3.list_object_annotations(Bucket=bucket, Key=key, VersionId=older["VersionId"])
    assert listed.get("Annotations", []) == [] and listed["AnnotationCount"] == 0, (
        f"the refused Put left annotations on the older version: {listed.get('Annotations')!r}"
    )

    s3.put_object_annotation(
        Bucket=bucket, Key=key, VersionId=older["VersionId"], AnnotationName=name,
        AnnotationPayload=b"tighten the opening", ObjectIfMatch=older["ETag"])
    stored = s3.get_object_annotation(
        Bucket=bucket, Key=key, VersionId=older["VersionId"], AnnotationName=name)
    body = stored["AnnotationPayload"].read()
    assert body == b"tighten the opening", f"the older version's annotation reads back as {body!r}"
    on_latest = _refusal(lambda: s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName=name))
    assert on_latest == _MISSING, f"the latest version should carry no {name!r}; reading it gave {on_latest!r}"

    refused_delete = _refusal(lambda: s3.delete_object_annotation(
        Bucket=bucket, Key=key, VersionId=older["VersionId"], AnnotationName=name,
        ObjectIfMatch=newer["ETag"]))
    assert refused_delete == _PRECONDITION, (
        f"Delete on the older version with the latest ETag gave {refused_delete!r}"
    )
    kept = s3.get_object_annotation(Bucket=bucket, Key=key, VersionId=older["VersionId"], AnnotationName=name)
    kept_body = kept["AnnotationPayload"].read()
    assert kept_body == b"tighten the opening", f"the refused Delete changed the annotation to {kept_body!r}"

    s3.delete_object_annotation(
        Bucket=bucket, Key=key, VersionId=older["VersionId"], AnnotationName=name,
        ObjectIfMatch=older["ETag"])
    gone = _refusal(lambda: s3.get_object_annotation(
        Bucket=bucket, Key=key, VersionId=older["VersionId"], AnnotationName=name))
    assert gone == _MISSING, f"after a Delete with the older version's ETag, reading it gave {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
