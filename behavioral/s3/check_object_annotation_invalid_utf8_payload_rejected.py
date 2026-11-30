"""object-annotation-invalid-utf8-payload-rejected."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-annotation-invalid-utf8-payload-rejected"
GROUP = "object_annotations"
SERVICES = ["s3"]

# Valid UTF-8 spanning one-, two-, three- and four-byte sequences.
_MULTIBYTE = "café ☕ 日本 \U0001f4c4".encode("utf-8")
# A two-byte lead followed by an ASCII byte instead of a continuation byte: not UTF-8.
_BROKEN = b"label:\xc3\x28"
_NOT_UTF8 = ("UnsupportedMediaType", "The request payload contains an unsupported media type.")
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


def _payload(s3, bucket: str, key: str, name: str) -> bytes:
    return s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName=name)["AnnotationPayload"].read()


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An annotation payload that is not valid UTF-8 is refused with 415 UnsupportedMediaType and not
    stored, while multi-byte UTF-8 and the Base64 form of the refused bytes are stored byte for byte.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annutf-")
    s3.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "LocationConstraint": ctx.region,
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        },
    )
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    key = "photos/harbour.jpg"
    s3.put_object(Bucket=bucket, Key=key, Body=b"\xff\xd8\xff\xe0jpeg")

    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="caption", AnnotationPayload=_MULTIBYTE)
    caption = _payload(s3, bucket, key, "caption")
    assert caption == _MULTIBYTE, f"multi-byte UTF-8 payload read back as {caption!r}, expected {_MULTIBYTE!r}"

    try:
        s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="label", AnnotationPayload=_BROKEN)
    except ClientError as exc:
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    else:
        raise AssertionError("a payload with an invalid UTF-8 sequence was accepted")
    assert got == _NOT_UTF8, f"invalid UTF-8 payload: expected {_NOT_UTF8!r}, got {got!r}"
    assert status == 415, f"invalid UTF-8 payload answered HTTP {status}, expected 415"

    missing = _refusal(lambda: s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="label"))
    assert missing == _MISSING_NOTE, f"refused annotation must not exist: expected {_MISSING_NOTE!r}, got {missing!r}"

    over_existing = _refusal(
        lambda: s3.put_object_annotation(
            Bucket=bucket, Key=key, AnnotationName="caption", AnnotationPayload=_BROKEN
        )
    )
    assert over_existing == _NOT_UTF8, (
        f"invalid UTF-8 over an existing name: expected {_NOT_UTF8!r}, got {over_existing!r}"
    )
    assert _payload(s3, bucket, key, "caption") == _MULTIBYTE, "refused overwrite altered the stored caption"

    encoded = base64.b64encode(_BROKEN)
    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="label", AnnotationPayload=encoded)
    label = _payload(s3, bucket, key, "label")
    assert base64.b64decode(label) == _BROKEN, f"Base64 payload read back as {label!r}, expected {encoded!r}"

    listing = s3.list_object_annotations(Bucket=bucket, Key=key)
    names = sorted(a["AnnotationName"] for a in listing["Annotations"])
    assert names == ["caption", "label"], f"object annotations were {names!r}, expected ['caption', 'label']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
