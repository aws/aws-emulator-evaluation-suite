"""bucket-versioning-status-key-absent-until-versioning-is-enabled."""

from __future__ import annotations

import base64
import time

from behavioral_harness import tags

CHECK = "bucket-versioning-status-key-absent-until-versioning-is-enabled"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

#: The first image, base64 of the exact bytes Pillow produces for a 64x64 solid
#: RGB(200, 30, 30) JPEG at quality 90. Carried as bytes so the check needs no Pillow.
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
_SECOND_B64 = (
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsKCwsNDhIQDQ4R"
    "DgsLEBYQERMUFRUVDA8XGBYUGBIUFRT/2wBDAQMEBAUEBQkFBQkUDQsNFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"
    "FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBT/wAARCABAAEADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAA"
    "AAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAk"
    "M2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKT"
    "lJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QA"
    "HwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdh"
    "cRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hp"
    "anN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk"
    "5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD5cooor+yD86CiiigAooooAKKKKACiiigAooooAKKKKACiiigA"
    "ooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKAP/2Q=="
)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetBucketVersioning on a never-versioned bucket omits `Status`; that absence is what lets a
    same-key overwrite destroy the previous bytes with no id to address them by, not even through
    Rekognition's `S3Object.Version`. Enabling versioning first keeps both images addressable by id.
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    first, second = base64.b64decode(_FIRST_B64), base64.b64decode(_SECOND_B64)
    assert first != second, (
        "the two seeded images must differ, otherwise 'the bytes changed' is not observable"
    )

    plain = _bucket(ctx, s3)
    fresh = s3.get_bucket_versioning(Bucket=plain)
    assert "Status" not in fresh, (
        f"a never-versioned bucket omits the Status key entirely — it is not 'Suspended' and not "
        f"null, and an emulator that fills it in has changed what a caller reading it concludes; "
        f"got {sorted(k for k in fresh if k != 'ResponseMetadata')!r}"
    )
    assert "MFADelete" not in fresh, (
        f"MFA delete was never configured, so that key is absent too; got "
        f"{sorted(k for k in fresh if k != 'ResponseMetadata')!r}"
    )

    s3.put_object(Bucket=plain, Key="alpha.jpg", Body=first, ContentType="image/jpeg")
    s3.put_object(Bucket=plain, Key="alpha.jpg", Body=second, ContentType="image/jpeg")
    keys = _keys(s3, plain)
    assert keys == ["alpha.jpg"], (
        f"two puts of one key leave one object in an unversioned bucket; listing returned {keys!r}"
    )
    body = s3.get_object(Bucket=plain, Key="alpha.jpg")["Body"].read()
    assert body == second, (
        f"the overwrite must have replaced the bytes; GetObject returned {len(body)} bytes, the "
        f"second upload was {len(second)}"
    )
    versions = _versions(s3, plain)
    assert versions == [("alpha.jpg", "null")], (
        f"an unversioned bucket reports the single object under the literal version id 'null'; got "
        f"{versions!r}"
    )

    # The first image is not merely overwritten, it is UNADDRESSABLE: nothing, not even a consumer
    # that reads S3 by reference instead of taking bytes inline, can name a version that holds it.
    stale_version = _error(lambda: rek.detect_labels(
        Image={"S3Object": {"Bucket": plain, "Name": "alpha.jpg", "Version": "1"}}))
    assert stale_version == (
        "InvalidS3ObjectException",
        "Unable to get object metadata from S3. Check object key, region and/or access permissions.",
    ), (
        f"DetectLabels given a Version on a never-versioned bucket must fail the same way as a "
        f"missing key — there is no such version to fetch; got {stale_version!r}"
    )

    # The counterfactual: the SAME two puts against a versioned bucket keep both images addressable.
    versioned = _bucket(ctx, s3)
    s3.put_bucket_versioning(Bucket=versioned, VersioningConfiguration={"Status": "Enabled"})
    enabled = _poll(lambda: s3.get_bucket_versioning(Bucket=versioned).get("Status"),
                    lambda st: st == "Enabled",
                    description=f"bucket {versioned} reports versioning Enabled")
    assert enabled == "Enabled", (
        f"once enabled, Status is present and reads 'Enabled'; got {enabled!r}"
    )
    put1 = s3.put_object(Bucket=versioned, Key="alpha.jpg", Body=first, ContentType="image/jpeg")
    v1 = put1.get("VersionId")
    assert v1 not in (None, "null"), f"a versioned put mints a real id; got {v1!r}"
    put2 = s3.put_object(Bucket=versioned, Key="alpha.jpg", Body=second, ContentType="image/jpeg")
    v2 = put2.get("VersionId")
    assert v2 not in (None, "null", v1), f"the second versioned put mints a DIFFERENT real id; got {v2!r}"
    both = _poll(lambda: _versions(s3, versioned), lambda v: len(v) == 2,
                 description=f"bucket {versioned} lists two versions of alpha.jpg")
    assert [k for k, _ in both] == ["alpha.jpg", "alpha.jpg"], (
        f"both versions are under the one key; got {both!r}"
    )
    assert sorted(v for _, v in both) == sorted([v1, v2]), (
        f"a versioned bucket mints real version ids, never the literal 'null'; got {both!r}"
    )
    assert _keys(s3, versioned) == ["alpha.jpg"], (
        f"ListObjectsV2 still shows one CURRENT object even with two versions; got "
        f"{_keys(s3, versioned)!r}"
    )

    # Rekognition reads S3 BY REFERENCE. Unqualified it sees the CURRENT bytes (second/blue);
    # given the older VersionId it reaches the one the overwrite would have erased on `plain`
    # (first/red) — the same relation GetObject proves, now through a consumer no wire recording
    # can carry, since DominantColors is computed from the fetched bytes, not echoed from the request.
    current = rek.detect_labels(Image={"S3Object": {"Bucket": versioned, "Name": "alpha.jpg"}},
                                Features=["IMAGE_PROPERTIES"])
    historical = rek.detect_labels(
        Image={"S3Object": {"Bucket": versioned, "Name": "alpha.jpg", "Version": v1}},
        Features=["IMAGE_PROPERTIES"])
    current_color = _top_color(current)
    historical_color = _top_color(historical)
    assert current_color == "blue", (
        f"unqualified, DetectLabels must read the CURRENT (second, blue) bytes; dominant color was "
        f"{current_color!r}"
    )
    assert historical_color == "red", (
        f"given VersionId={v1!r}, DetectLabels must read the HISTORICAL (first, red) bytes the "
        f"overwrite demoted, not the current ones; dominant color was {historical_color!r}"
    )


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-scn-images-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one region CreateBucket rejects a LocationConstraint for.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Every object VERSION and delete marker, then the bucket; a failed delete raises."""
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


def _error(fn) -> tuple[str, str]:
    """(error code, error message) of a call that must FAIL; a success is a mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _top_color(detect_labels_response: dict) -> str:
    """The SimplifiedColor of the dominant color IMAGE_PROPERTIES reports for the most pixels."""
    colors = detect_labels_response["ImageProperties"]["DominantColors"]
    assert colors, f"IMAGE_PROPERTIES must report at least one dominant color; got {colors!r}"
    return max(colors, key=lambda c: c["PixelPercent"])["SimplifiedColor"]


def _keys(s3, bucket: str) -> list[str]:
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        out.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(out)


def _versions(s3, bucket: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        out.extend((v["Key"], v["VersionId"]) for v in page.get("Versions") or [])
    return sorted(out)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
