"""annotation-put-rejected-for-a-payload-that-is-not-utf8."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-put-rejected-for-a-payload-that-is-not-utf8"
GROUP = "object_annotations"
SERVICES = ["s3"]


def _refusal(fn) -> tuple:
    """(status, code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"],
                err.get("Message"))
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An annotation payload must be UTF-8 text: bytes that do not decode are refused with HTTP 415
    and store nothing, while multi-byte UTF-8 under the same name is stored byte for byte.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annutf-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    key = "photos/harbour.jpg"
    s3.put_object(Bucket=bucket, Key=key, Body=b"\xff\xd8\xff\xe0 image bytes")

    # 0xC3 opens a two-byte sequence that 0x28 cannot continue, so this never decodes as UTF-8.
    broken = b"caption: \xc3\x28 harbour at dusk"
    got = _refusal(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="caption", AnnotationPayload=broken,
    ))
    assert got == (415, "UnsupportedMediaType",
                   "The request payload contains an unsupported media type."), (
        f"a payload of invalid UTF-8 was answered {got!r}, expected HTTP 415 UnsupportedMediaType"
    )

    absent = []
    try:
        s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="caption")
    except ClientError as exc:
        absent = [exc.response["Error"]["Code"], exc.response["Error"].get("Message")]
    assert absent == ["NoSuchAnnotation", "The specified annotation does not exist."], (
        f"reading the refused annotation gave {absent!r}"
    )

    text = "caption: café au port, 港の夕暮れ ☕".encode("utf-8")
    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="caption", AnnotationPayload=text)
    body = s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="caption"
    )["AnnotationPayload"].read()
    assert body == text, f"the UTF-8 caption returned {body!r}, expected {text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
