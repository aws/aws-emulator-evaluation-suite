"""detect-labels-on-a-jpg-named-object-holding-text-rejected-invalid-image-format."""

from __future__ import annotations

import base64

from behavioral_harness import tags

CHECK = "detect-labels-on-a-jpg-named-object-holding-text-rejected-invalid-image-format"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

_FIRST_B64 = (
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsKCwsNDhIQDQ4R"
    "DgsLEBYQERMUFRUVDA8XGBYUGBIUFRT/2wBDAQMEBAUEBQkFBQkUDQsNFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"
    "FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBT/wAARCABAAEADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAA"
    "AAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAk"
    "M2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKT"
    "lJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QA"
    "HwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdh"
    "cRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hp"
    "anN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk"
    "5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDwKiiivzI/uMKKKKACiiigAooooAKKKKACiiigAooooAKKKKAC"
    "iiigAooooAKKKKACiiigAooooAKKKKACiiigAooooA//2Q=="
)


@tags("axis:rejection", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An object whose KEY ends `.jpg` and whose Content-Type says `image/jpeg` but whose bytes are
    text is rejected InvalidImageFormatException with its exact message — a different code from a
    missing key — and the metadata that lied is still on the object afterwards.
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    bucket = _bucket(ctx, s3)

    # Full setup: a real image, so bucket, bytes and permissions are demonstrably fine.
    s3.put_object(Bucket=bucket, Key="alpha.jpg", Body=base64.b64decode(_FIRST_B64),
                  ContentType="image/jpeg")

    # Break exactly one thing: the BYTES. Key suffix and Content-Type both still claim a JPEG.
    lie = b"this is not a jpeg, it is a sentence that happens to be stored under a .jpg key\n"
    s3.put_object(Bucket=bucket, Key="beta.jpg", Body=lie, ContentType="image/jpeg")
    got = _error(lambda: rek.detect_labels(
        Image={"S3Object": {"Bucket": bucket, "Name": "beta.jpg"}},
        MaxLabels=10, MinConfidence=70))
    expected = ("InvalidImageFormatException", "Request has invalid image format")
    assert got == expected, (
        f"bytes that are not a decodable image are rejected with the exact code and message "
        f"{expected!r} — a DIFFERENT code from the missing-key case; got {got!r}"
    )

    # The effect is ABSENT: nothing was analysed, and the misleading metadata is untouched — so the
    # rejection cannot be attributed to S3 having rewritten anything.
    head = s3.head_object(Bucket=bucket, Key="beta.jpg")
    assert head["ContentType"] == "image/jpeg", (
        f"the object still claims to be a JPEG, which is what makes the rejection a claim about the "
        f"bytes; got {head['ContentType']!r}"
    )
    assert head["ContentLength"] == len(lie), (
        f"the stored bytes are unchanged; HeadObject reports {head['ContentLength']} of "
        f"{len(lie)} bytes"
    )
    body = s3.get_object(Bucket=bucket, Key="beta.jpg")["Body"].read()
    assert body == lie, (
        f"GetObject must return the same non-image bytes; got {len(body)} bytes"
    )

    # Positive control in the same file: the real image under the same suffix and content type works.
    ok = rek.detect_labels(Image={"S3Object": {"Bucket": bucket, "Name": "alpha.jpg"}},
                           MaxLabels=10, MinConfidence=70)
    assert len(ok["Labels"]) >= 1, (
        f"the control call on real JPEG bytes must return labels; got {ok['Labels']!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; an unexpected success raises instead of returning."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError(
        f"the call succeeded; real AWS rejects it, so there is no error code, got {result!r}"
    )


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-scn-images-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
