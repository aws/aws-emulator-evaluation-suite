"""annotation-delete-by-invalid-character-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-delete-by-invalid-character-name-rejected"
GROUP = "annotations"
SERVICES = ["s3"]

_KEY = "ledger/2025/entries.csv"
_STORED = "draft-notes"
_BAD_CHARS = ("InvalidAnnotation", "Your annotation name contains invalid characters.", 400)
_ABSENT = ("NoSuchAnnotation", "The specified annotation does not exist.", 404)


def _refusal(fn):
    """(code, message, HTTP status) of the ClientError fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    """Delete every object version and then the bucket; a missing bucket counts as gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _names(s3, bucket: str) -> list:
    listed = s3.list_object_annotations(Bucket=bucket, Key=_KEY)
    return sorted(a["AnnotationName"] for a in listed["Annotations"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleting or reading an annotation by a name with a space, slash or '!' is refused as an
    invalid name and removes nothing, while the stored name's own delete succeeds.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ann-delchars-").lower()[:63]
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _empty_bucket_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"id,amount\n1,10\n")
    s3.put_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName=_STORED,
                             AnnotationPayload=b'{"state":"draft"}')
    assert _names(s3, bucket) == [_STORED], f"after one put the object lists {_names(s3, bucket)!r}"

    # Each spelling differs from the stored name only by one character outside the allowed set.
    for bad in ("draft notes", "draft/notes", "draft!notes"):
        got = _refusal(lambda n=bad: s3.delete_object_annotation(
            Bucket=bucket, Key=_KEY, AnnotationName=n))
        assert got == _BAD_CHARS, f"DeleteObjectAnnotation of {bad!r} answered {got!r}, expected {_BAD_CHARS!r}"
        got = _refusal(lambda n=bad: s3.get_object_annotation(
            Bucket=bucket, Key=_KEY, AnnotationName=n))
        assert got == _BAD_CHARS, f"GetObjectAnnotation of {bad!r} answered {got!r}, expected {_BAD_CHARS!r}"

    assert _names(s3, bucket) == [_STORED], (
        f"refused deletes changed the object's annotations to {_names(s3, bucket)!r}")
    payload = s3.get_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName=_STORED)[
        "AnnotationPayload"].read()
    assert payload == b'{"state":"draft"}', f"the stored annotation now reads {payload!r}"

    s3.delete_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName=_STORED)
    got = _refusal(lambda: s3.get_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName=_STORED))
    assert got == _ABSENT, f"reading the deleted annotation answered {got!r}, expected {_ABSENT!r}"
    assert _names(s3, bucket) == [], f"after its delete the object still lists {_names(s3, bucket)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
