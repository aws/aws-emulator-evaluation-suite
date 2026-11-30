"""copy-object-in-place-exclude-directive-strips-the-objects-own-annotations."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-in-place-exclude-directive-strips-the-objects-own-annotations"
GROUP = "object_annotations"
SERVICES = ["s3"]

_KEY = "reports/quarter.csv"
_BODY = b"region,total\nwest,40\n"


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


def _annotation_names(s3, bucket: str, key: str) -> list[str]:
    names: list[str] = []
    kwargs = {"Bucket": bucket, "Key": key}
    while True:
        page = s3.list_object_annotations(**kwargs)
        names.extend(a["AnnotationName"] for a in page.get("Annotations", []))
        token = page.get("NextContinuationToken")
        if not token:
            return sorted(names)
        kwargs["ContinuationToken"] = token


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Copying an object onto itself keeps its annotations by default, while the same in-place
    copy with AnnotationDirective=EXCLUDE leaves the rewritten object with none and its body intact.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-anninpl-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY, Metadata={"revision": "1"})
    s3.put_object_annotation(
        Bucket=bucket, Key=_KEY, AnnotationName="owner", AnnotationPayload=b"finance team"
    )
    s3.put_object_annotation(
        Bucket=bucket, Key=_KEY, AnnotationName="retention", AnnotationPayload=b"seven years"
    )

    # Control: an in-place copy (a metadata change) with the default directive.
    s3.copy_object(
        Bucket=bucket, Key=_KEY, CopySource={"Bucket": bucket, "Key": _KEY},
        MetadataDirective="REPLACE", Metadata={"revision": "2"},
    )
    head = s3.head_object(Bucket=bucket, Key=_KEY)
    assert head["Metadata"] == {"revision": "2"}, (
        f"the in-place copy did not replace the metadata: {head['Metadata']!r}"
    )
    kept = _annotation_names(s3, bucket, _KEY)
    assert kept == ["owner", "retention"], (
        f"an in-place copy with the default directive must keep both annotations, listed {kept!r}"
    )
    owner = s3.get_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName="owner")
    payload = owner["AnnotationPayload"].read()
    assert payload == b"finance team", f"the kept annotation's payload became {payload!r}"

    # The same in-place copy, now excluding annotations.
    s3.copy_object(
        Bucket=bucket, Key=_KEY, CopySource={"Bucket": bucket, "Key": _KEY},
        MetadataDirective="REPLACE", Metadata={"revision": "3"}, AnnotationDirective="EXCLUDE",
    )
    head = s3.head_object(Bucket=bucket, Key=_KEY)
    assert head["Metadata"] == {"revision": "3"}, (
        f"the EXCLUDE in-place copy did not replace the metadata: {head['Metadata']!r}"
    )
    left = _annotation_names(s3, bucket, _KEY)
    assert left == [], f"an in-place copy with EXCLUDE must leave no annotations, listed {left!r}"
    got = _refusal(
        lambda: s3.get_object_annotation(Bucket=bucket, Key=_KEY, AnnotationName="retention")
    )
    assert got == ("NoSuchAnnotation", "The specified annotation does not exist."), (
        f"reading an excluded annotation answered {got!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert body == _BODY, f"the in-place copy changed the object's bytes to {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
