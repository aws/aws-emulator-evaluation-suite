"""detect-labels-on-a-missing-s3-object-rejected-invalid-s3-object."""

from __future__ import annotations

import base64

from behavioral_harness import tags

CHECK = "detect-labels-on-a-missing-s3-object-rejected-invalid-s3-object"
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
    """DetectLabels naming a key that does not exist in an EXISTING bucket is rejected
    InvalidS3ObjectException with its exact message, the key really is absent, and the identical
    request against a key that IS there returns labels.
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    bucket = _bucket(ctx, s3)

    # Full setup: one real image, so the bucket and the permissions are demonstrably fine.
    s3.put_object(Bucket=bucket, Key="alpha.jpg", Body=base64.b64decode(_FIRST_B64),
                  ContentType="image/jpeg")
    keys = _keys(s3, bucket)
    assert keys == ["alpha.jpg"], f"setup should seed exactly one object; listing returned {keys!r}"

    # Break exactly one thing: point the same request at a key nobody uploaded.
    got = _error(lambda: rek.detect_labels(
        Image={"S3Object": {"Bucket": bucket, "Name": "gamma.jpg"}},
        MaxLabels=10, MinConfidence=70))
    expected = (
        "InvalidS3ObjectException",
        "Unable to get object metadata from S3. Check object key, region and/or access permissions.",
    )
    assert got == expected, (
        f"DetectLabels naming a missing key is rejected with the exact code and message "
        f"{expected!r} — not NoSuchKey, which is S3's code, and not AccessDenied; got {got!r}"
    )

    # The effect is ABSENT: the key genuinely does not exist, so nothing could have been analysed.
    assert _head_code(s3, bucket, "gamma.jpg") == "404", (
        f"the missing key must really be missing; HeadObject reported "
        f"{_head_code(s3, bucket, 'gamma.jpg')!r}"
    )
    assert _keys(s3, bucket) == ["alpha.jpg"], (
        f"the rejected call must not create anything; listing returned {_keys(s3, bucket)!r}"
    )

    # Positive control in the same file: the identical request on the seeded key returns labels.
    ok = rek.detect_labels(Image={"S3Object": {"Bucket": bucket, "Name": "alpha.jpg"}},
                           MaxLabels=10, MinConfidence=70)
    assert len(ok["Labels"]) >= 1, (
        f"the control call must return at least one label, proving the bucket, the bytes and the "
        f"permissions are all fine and only the key was wrong; got {ok['Labels']!r}"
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


def _head_code(s3, bucket: str, key: str) -> str:
    """HeadObject's error code for an absent key — '404', which is what S3 returns for HEAD."""
    from botocore.exceptions import ClientError

    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"{key!r} exists in {bucket!r}; the absence claim is not testable")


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


def _keys(s3, bucket: str) -> list[str]:
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        out.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(out)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
