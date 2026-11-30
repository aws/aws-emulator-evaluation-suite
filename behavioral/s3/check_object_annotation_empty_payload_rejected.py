"""object-annotation-empty-payload-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-annotation-empty-payload-rejected"
GROUP = "object_annotations"
SERVICES = ["s3"]

_EMPTY_REFUSED = (
    "EntityTooSmall",
    "Your proposed upload is smaller than the minimum allowed size",
)
_MISSING_NOTE = ("NoSuchAnnotation", "The specified annotation does not exist.")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        body = exc.response.get("Error", {})
        return body.get("Code"), body.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket; raises on any other error."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _note_names(s3, bucket: str, key: str) -> list:
    listing = s3.list_object_annotations(Bucket=bucket, Key=key)
    return sorted(a["AnnotationName"] for a in listing["Annotations"])


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A zero-byte annotation payload is refused with EntityTooSmall while a one-byte one is stored,
    and the refusal neither creates the annotation nor clears an existing one of that name.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annempty-")
    s3.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "LocationConstraint": ctx.region,
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        },
    )
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    key = "ledger/2026-q1.csv"
    s3.put_object(Bucket=bucket, Key=key, Body=b"id,amount\n1,40\n")

    # The legal neighbour: the documented minimum of one byte is accepted and reads back.
    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="reviewer", AnnotationPayload=b"y")
    kept = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="reviewer")
    kept_bytes = kept["AnnotationPayload"].read()
    assert kept_bytes == b"y", f"one-byte payload read back as {kept_bytes!r}, expected b'y'"

    fresh = _refusal(
        lambda: s3.put_object_annotation(
            Bucket=bucket, Key=key, AnnotationName="summary", AnnotationPayload=b""
        )
    )
    assert fresh == _EMPTY_REFUSED, f"empty payload on a new name: expected {_EMPTY_REFUSED!r}, got {fresh!r}"

    missing = _refusal(lambda: s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="summary"))
    assert missing == _MISSING_NOTE, f"refused annotation must not exist: expected {_MISSING_NOTE!r}, got {missing!r}"

    overwrite = _refusal(
        lambda: s3.put_object_annotation(
            Bucket=bucket, Key=key, AnnotationName="reviewer", AnnotationPayload=b""
        )
    )
    assert overwrite == _EMPTY_REFUSED, (
        f"empty payload over an existing name: expected {_EMPTY_REFUSED!r}, got {overwrite!r}"
    )

    after = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="reviewer")
    after_bytes = after["AnnotationPayload"].read()
    assert after_bytes == b"y", f"refused overwrite changed the stored payload to {after_bytes!r}"

    names = _note_names(s3, bucket, key)
    assert names == ["reviewer"], f"object annotations after the refusals were {names!r}, expected ['reviewer']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
