"""put-object-annotation-on-delete-marker-version-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'put-object-annotation-on-delete-marker-version-rejected'
GROUP = 'object-annotations'
SERVICES = ['s3']

_MARKER_REFUSAL = ("MethodNotAllowed", "The specified method is not allowed against this resource.", 405)


def _rejection(fn):
    """The (code, message, status) triple ``fn`` fails with; returning normally is an AssertionError."""
    try:
        outcome = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, the call returned {outcome!r}")


def _tear_down_versioned(s3, bucket: str) -> None:
    """Delete all versions and markers and then the bucket; a missing bucket is already torn down."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Annotating a delete marker by its version id is refused 405 MethodNotAllowed, while the
    data version under the marker accepts the same annotation and lists it alone.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dm-annot-")
    extra = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(lambda: _tear_down_versioned(s3, bucket))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "media/clip-07.bin"
    kept_version = s3.put_object(Bucket=bucket, Key=key, Body=b"\x00\x01frame")["VersionId"]
    dropped = s3.delete_object(Bucket=bucket, Key=key)
    assert dropped.get("DeleteMarker") is True, f"the delete did not report a marker: {dropped!r}"
    marker = dropped["VersionId"]

    accepted = s3.put_object_annotation(Bucket=bucket, Key=key, VersionId=kept_version,
                                        AnnotationName="reviewer", AnnotationPayload=b"approved")
    assert accepted["ObjectVersionId"] == kept_version, (
        f"the annotation landed on a version other than the one addressed: {accepted!r}")

    got = _rejection(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=key, VersionId=marker,
        AnnotationName="reviewer", AnnotationPayload=b"approved"))
    assert got == _MARKER_REFUSAL, (
        f"annotating the delete marker gave {got!r}, expected {_MARKER_REFUSAL!r}")

    on_data = s3.list_object_annotations(Bucket=bucket, Key=key, VersionId=kept_version)
    names = [a["AnnotationName"] for a in on_data["Annotations"]]
    assert names == ["reviewer"], f"the data version lists annotations {names!r}, expected ['reviewer']"

    payload = s3.get_object_annotation(Bucket=bucket, Key=key, VersionId=kept_version,
                                       AnnotationName="reviewer")["AnnotationPayload"].read()
    assert payload == b"approved", f"the data version's annotation payload is {payload!r}"

    latest = [m for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key)
              for m in page.get("DeleteMarkers", []) if m["IsLatest"]]
    assert [m["VersionId"] == marker for m in latest] == [True], (
        f"the current entry for the key is not the original marker: {latest!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
