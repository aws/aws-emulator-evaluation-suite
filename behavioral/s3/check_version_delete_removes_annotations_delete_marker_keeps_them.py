"""version-delete-removes-annotations-delete-marker-keeps-them."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "version-delete-removes-annotations-delete-marker-keeps-them"
GROUP = "object_annotations"
SERVICES = ["s3"]

ANNOTATION_MISSING = ("NoSuchAnnotation", "The specified annotation does not exist.")
VERSION_MISSING = ("NoSuchVersion", "The specified version does not exist.")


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


def _empty_and_delete(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _names(s3, bucket: str, key: str, **version) -> list:
    out = []
    pages = s3.get_paginator("list_object_annotations").paginate(Bucket=bucket, Key=key, **version)
    for page in pages:
        out.extend(a["AnnotationName"] for a in page.get("Annotations", []))
    return sorted(out)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a versioned bucket a plain DELETE leaves a delete marker and the version keeps its
    annotations, while deleting a version by its id removes the annotations with it: an object
    later written to that key starts with none.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annvdel-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    # A plain DELETE: the version underneath the marker keeps its annotation.
    kept_key = "ledger/kept.csv"
    kept_v = s3.put_object(Bucket=bucket, Key=kept_key, Body=b"id,amount\n1,10\n")["VersionId"]
    s3.put_object_annotation(
        Bucket=bucket, Key=kept_key, AnnotationName="owner", AnnotationPayload=b"finance"
    )
    marker = s3.delete_object(Bucket=bucket, Key=kept_key)
    assert marker.get("DeleteMarker") is True, f"a plain DELETE answered {marker!r}, not a delete marker"
    under = s3.get_object_annotation(
        Bucket=bucket, Key=kept_key, AnnotationName="owner", VersionId=kept_v
    )
    assert under["AnnotationPayload"].read() == b"finance", (
        "the version under the delete marker lost its annotation payload"
    )
    listed = _names(s3, bucket, kept_key, VersionId=kept_v)
    assert listed == ["owner"], f"the version under the delete marker lists {listed!r}, not ['owner']"

    # Removing the marker makes that version current again, annotation and all.
    s3.delete_object(Bucket=bucket, Key=kept_key, VersionId=marker["VersionId"])
    restored = s3.get_object_annotation(Bucket=bucket, Key=kept_key, AnnotationName="owner")
    assert restored["ObjectVersionId"] == kept_v, (
        "after the delete marker was removed the annotation read resolved to a version other "
        "than the one written first"
    )
    assert restored["AnnotationPayload"].read() == b"finance", (
        "the restored current version reads a different annotation payload than 'finance'"
    )

    # A version-targeted DELETE: the version and its annotation are gone for good.
    gone_key = "ledger/purged.csv"
    gone_v = s3.put_object(Bucket=bucket, Key=gone_key, Body=b"id,amount\n2,20\n")["VersionId"]
    s3.put_object_annotation(
        Bucket=bucket, Key=gone_key, AnnotationName="owner", AnnotationPayload=b"payroll"
    )
    before = _names(s3, bucket, gone_key)
    assert before == ["owner"], f"the annotated version lists {before!r} before its delete"
    s3.delete_object(Bucket=bucket, Key=gone_key, VersionId=gone_v)

    got = _refusal(
        lambda: s3.get_object_annotation(
            Bucket=bucket, Key=gone_key, AnnotationName="owner", VersionId=gone_v
        )
    )
    assert got == VERSION_MISSING, f"reading the deleted version's annotation gave {got!r}"
    left = s3.list_object_versions(Bucket=bucket, Prefix=gone_key)
    left_ids = [v["VersionId"] for v in left.get("Versions", []) + left.get("DeleteMarkers", [])]
    assert left_ids == [], f"a version-targeted delete left {len(left_ids)} version(s) or marker(s)"

    fresh_v = s3.put_object(Bucket=bucket, Key=gone_key, Body=b"id,amount\n3,30\n")["VersionId"]
    assert fresh_v != gone_v, "the rewritten key reused the deleted version id"
    fresh = _names(s3, bucket, gone_key)
    assert fresh == [], f"a new object at the purged key inherited annotations {fresh!r}"
    got = _refusal(
        lambda: s3.get_object_annotation(Bucket=bucket, Key=gone_key, AnnotationName="owner")
    )
    assert got == ANNOTATION_MISSING, f"reading the purged annotation off the new object gave {got!r}"

    # The other key's annotation is untouched by the purge.
    still = s3.get_object_annotation(Bucket=bucket, Key=kept_key, AnnotationName="owner")
    assert still["AnnotationPayload"].read() == b"finance", (
        "purging one key's version changed another key's annotation"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
