"""copy-object-from-a-noncurrent-version-carries-that-versions-annotations."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-from-a-noncurrent-version-carries-that-versions-annotations"
GROUP = "object_annotations"
SERVICES = ["s3"]

_KEY = "contracts/msa.txt"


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


def _purge_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _stage(s3, bucket: str, key: str) -> bytes:
    got = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="stage")
    return got["AnnotationPayload"].read()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """CopyObject from a noncurrent version copies that version's bytes and annotations, not the
    current version's, so annotations travel with the version a copy names.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-annver-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _purge_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    v1 = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"terms, first draft").get("VersionId")
    assert isinstance(v1, str) and v1 and v1 != "null", (
        f"a write to a versioned bucket returned version id {v1!r}"
    )
    s3.put_object_annotation(
        Bucket=bucket, Key=_KEY, VersionId=v1, AnnotationName="stage", AnnotationPayload=b"draft"
    )
    v2 = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"terms, signed").get("VersionId")
    assert isinstance(v2, str) and v2 and v2 != "null", (
        f"an overwrite in a versioned bucket returned version id {v2!r}"
    )
    assert v2 != v1, f"the overwrite reused version id {v1!r}"
    s3.put_object_annotation(
        Bucket=bucket, Key=_KEY, AnnotationName="stage", AnnotationPayload=b"signed"
    )

    # Control: a copy of the current version carries the current version's annotation.
    s3.copy_object(Bucket=bucket, Key="copies/current.txt", CopySource={"Bucket": bucket, "Key": _KEY})
    current = _stage(s3, bucket, "copies/current.txt")
    assert current == b"signed", f"a copy of the current version carried stage {current!r}"

    s3.copy_object(
        Bucket=bucket, Key="copies/draft.txt",
        CopySource={"Bucket": bucket, "Key": _KEY, "VersionId": v1},
    )
    body = s3.get_object(Bucket=bucket, Key="copies/draft.txt")["Body"].read()
    assert body == b"terms, first draft", f"the copy of the first version holds {body!r}"
    draft = _stage(s3, bucket, "copies/draft.txt")
    assert draft == b"draft", f"a copy of the noncurrent version carried stage {draft!r}"

    # Both source versions keep their own annotation.
    old = s3.get_object_annotation(Bucket=bucket, Key=_KEY, VersionId=v1, AnnotationName="stage")
    assert old["AnnotationPayload"].read() == b"draft", "the first version's annotation changed"
    assert _stage(s3, bucket, _KEY) == b"signed", "the current version's annotation changed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
