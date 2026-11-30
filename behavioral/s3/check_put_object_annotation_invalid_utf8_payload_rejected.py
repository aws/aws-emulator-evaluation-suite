"""put-object-annotation-invalid-utf8-payload-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-annotation-invalid-utf8-payload-rejected"
GROUP = "object-annotations"
SERVICES = ["s3"]

_TEXT = "café ☕ menu"
_REFUSED_MESSAGE = "The request payload contains an unsupported media type."


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the error fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return err.get("Code"), err.get("Message"), status
    raise AssertionError(f"S3 accepted a request it should refuse; it answered {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a leftover raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                answer = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
                if answer.get("Errors"):
                    raise RuntimeError(f"{len(answer['Errors'])} version(s) survived: {answer['Errors'][:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An annotation payload must be valid UTF-8: a multibyte text payload round-trips byte for
    byte, the same bytes cut inside the last character are refused with 415 and stored nowhere.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ann-utf8-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "menus/breakfast.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"breakfast menu")

    good = _TEXT.encode("utf-8")
    # Dropping the final byte splits the 3-byte encoding of the last non-ASCII character.
    cut = "café ☕".encode("utf-8")[:-1]
    assert len(good) > len(_TEXT) and cut.endswith(b"\xe2\x98"), f"test data is not multibyte: {cut!r}"

    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="caption", AnnotationPayload=good)
    stored = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="caption")
    stored_bytes = stored["AnnotationPayload"].read()
    assert stored_bytes == good, f"a valid UTF-8 payload came back as {stored_bytes!r}, expected {good!r}"

    code, message, status = _refusal(
        lambda: s3.put_object_annotation(
            Bucket=bucket, Key=key, AnnotationName="caption-cut", AnnotationPayload=cut
        )
    )
    assert (code, status) == ("UnsupportedMediaType", 415), (
        f"a payload ending in a split UTF-8 sequence answered {code!r} with HTTP {status!r}, "
        "expected UnsupportedMediaType with HTTP 415"
    )
    assert message == _REFUSED_MESSAGE, f"UnsupportedMediaType carried message {message!r}"

    code, message, status = _refusal(
        lambda: s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="caption-cut")
    )
    assert (code, message) == ("NoSuchAnnotation", "The specified annotation does not exist."), (
        f"reading the refused annotation answered {code!r}: {message!r}"
    )

    listed = s3.list_object_annotations(Bucket=bucket, Key=key)
    names = sorted(a["AnnotationName"] for a in listed["Annotations"])
    assert names == ["caption"], f"after the refused write the object lists annotations {names!r}"

    # The refused write to a sibling name leaves the stored annotation intact.
    again = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="caption")
    again_bytes = again["AnnotationPayload"].read()
    assert again_bytes == good, f"the stored annotation changed to {again_bytes!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
