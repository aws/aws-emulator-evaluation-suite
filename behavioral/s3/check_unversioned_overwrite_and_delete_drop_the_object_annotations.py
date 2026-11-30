"""unversioned-overwrite-and-delete-drop-the-object-annotations."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unversioned-overwrite-and-delete-drop-the-object-annotations"
GROUP = "object_annotations"
SERVICES = ["s3"]

ANNOTATION_MISSING = ("NoSuchAnnotation", "The specified annotation does not exist.")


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


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _names(s3, bucket: str, key: str) -> list:
    out = []
    for page in s3.get_paginator("list_object_annotations").paginate(Bucket=bucket, Key=key):
        out.extend(a["AnnotationName"] for a in page.get("Annotations", []))
    return sorted(out)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """In an unversioned bucket annotations belong to the object, not the key: writing them leaves
    the object's ETag alone, and an overwrite or a delete then re-put of the key starts with none.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annplain-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    over_key = "catalog/item-17.json"
    gone_key = "catalog/item-18.json"
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=over_key), "NoSuchKey"))
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=gone_key), "NoSuchKey"))

    first = s3.put_object(Bucket=bucket, Key=over_key, Body=b'{"sku":17,"rev":1}')
    for name, payload in (("reviewer", b"ops"), ("stage", b"draft")):
        s3.put_object_annotation(
            Bucket=bucket, Key=over_key, AnnotationName=name, AnnotationPayload=payload
        )
    s3.put_object(Bucket=bucket, Key=gone_key, Body=b'{"sku":18,"rev":1}')
    s3.put_object_annotation(
        Bucket=bucket, Key=gone_key, AnnotationName="reviewer", AnnotationPayload=b"ops"
    )

    head = s3.head_object(Bucket=bucket, Key=over_key)
    assert head["ETag"] == first["ETag"], "writing annotations changed the object's ETag"
    listed = _names(s3, bucket, over_key)
    assert listed == ["reviewer", "stage"], f"the annotated object lists {listed!r}"
    control = _names(s3, bucket, gone_key)
    assert control == ["reviewer"], f"the second annotated object lists {control!r}"

    # An overwrite replaces the object; the new one carries no annotations.
    second = s3.put_object(Bucket=bucket, Key=over_key, Body=b'{"sku":17,"rev":2}')
    assert second["ETag"] != first["ETag"], "the overwrite kept the first object's ETag"
    after = _names(s3, bucket, over_key)
    assert after == [], f"the overwritten object still lists annotations {after!r}"
    got = _refusal(
        lambda: s3.get_object_annotation(Bucket=bucket, Key=over_key, AnnotationName="stage")
    )
    assert got == ANNOTATION_MISSING, f"reading an annotation off the overwritten object gave {got!r}"

    # A delete then a re-put of the key: the annotation went with the deleted object.
    s3.delete_object(Bucket=bucket, Key=gone_key)
    s3.put_object(Bucket=bucket, Key=gone_key, Body=b'{"sku":18,"rev":2}')
    again = _names(s3, bucket, gone_key)
    assert again == [], f"the re-put object inherited annotations {again!r}"
    got = _refusal(
        lambda: s3.get_object_annotation(Bucket=bucket, Key=gone_key, AnnotationName="reviewer")
    )
    assert got == ANNOTATION_MISSING, f"reading the deleted object's annotation gave {got!r}"

    # The new object still takes annotations of its own.
    s3.put_object_annotation(
        Bucket=bucket, Key=over_key, AnnotationName="stage", AnnotationPayload=b"final"
    )
    fresh = s3.get_object_annotation(Bucket=bucket, Key=over_key, AnnotationName="stage")
    assert fresh["AnnotationPayload"].read() == b"final", (
        "the overwritten object's own annotation did not read back as 'final'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
