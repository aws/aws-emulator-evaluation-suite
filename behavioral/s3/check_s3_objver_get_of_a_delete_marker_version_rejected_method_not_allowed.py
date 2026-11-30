"""s3-objver-get-of-a-delete-marker-version-rejected-method-not-allowed."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-objver-get-of-a-delete-marker-version-rejected-method-not-allowed"
GROUP = "object-version-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetObject with a delete marker's own version id is 405 MethodNotAllowed, flagged as a marker.

    Real S3 echoes the marker's own headers and its exact message on the refusal, not a 404 or an
    empty 200; the positive control confirms the version beneath the marker still reads.
    """
    s3 = ctx.client("s3")
    bucket = _new_versioned_bucket(ctx, s3, "sim2real-scn-objver-dmget-")
    puts = _seed_estate(s3, bucket)
    marker = s3.delete_object(Bucket=bucket, Key=_ARCHIVE_KEY)["VersionId"]

    code, message, status, hdrs = _error(
        lambda: s3.get_object(Bucket=bucket, Key=_ARCHIVE_KEY, VersionId=marker)
    )
    assert (code, message, status) == (
        "MethodNotAllowed", "The specified method is not allowed against this resource.", 405,
    ), (
        f"GET on a delete marker's version id must be MethodNotAllowed/405 with the exact AWS "
        f"message; got {(code, message, status)!r}"
    )
    assert hdrs == {"x-amz-delete-marker": "true", "x-amz-version-id": marker}, (
        f"the refusal must say it hit a delete marker and echo the marker's id; headers were {hdrs!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=_ARCHIVE_KEY,
                         VersionId=puts["archive"]["VersionId"])["Body"].read()
    assert body == _ARCHIVE_BODY, (
        f"positive control: the version beneath the marker is still readable by id; got {body!r}"
    )


#: The two seed objects this check writes, byte-for-byte: the first
#: through a BucketDeployment (which sets Content-Type from the .txt extension), the second through a
#: custom-resource Lambda's bare put_object a few seconds later (no Content-Type, so S3's default).
_PROD_KEY = "prod_data.txt"
_PROD_BODY = b"Production data for e-commerce system"
_ARCHIVE_KEY = "archive_data.txt"
_ARCHIVE_BODY = b"Archived records from 2021 migration"

#: Bound on the server-clock barrier. LastModified has one-second resolution, so two writes inside one
#: second TIE and "the most recently modified object" stops being decidable; the barrier waits for the
#: S3 server's own clock to pass the earlier write's second. Seconds in practice.
_CLOCK_DEADLINE_S = 30.0


def _new_versioned_bucket(ctx, s3, prefix: str, *, versioned: bool = True) -> str:
    """A uniquely-named bucket, versioning enabled, whose empty-and-delete teardown is registered at once."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is the one region-pinned case: S3 refuses a LocationConstraint naming it.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; NoSuchBucket means it is gone."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _server_now(s3, bucket: str):
    """The S3 server's own clock, read off a HeadBucket response's Date header (second resolution)."""
    from email.utils import parsedate_to_datetime

    hdrs = s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPHeaders"]
    return parsedate_to_datetime(hdrs["date"])


def _after_second(s3, bucket: str, stamp) -> None:
    """Block until the SERVER clock is strictly past `stamp`'s second — a bounded poll, not a sleep.

    The condition is read from the service, so the barrier holds on any target whose Date header and
    LastModified share a clock, and a target whose clock never advances fails loudly at the deadline.
    """
    import time

    deadline = time.monotonic() + _CLOCK_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        last = _server_now(s3, bucket)
        if last.replace(microsecond=0) > stamp.replace(microsecond=0):
            return
        time.sleep(0.25)
    raise AssertionError(
        f"the server clock never passed {stamp.isoformat()} within {_CLOCK_DEADLINE_S}s; last Date "
        f"header read {last!r}")


def _last_modified(s3, bucket: str, key: str, version_id: str):
    return s3.head_object(Bucket=bucket, Key=key, VersionId=version_id)["LastModified"]


def _seed_estate(s3, bucket: str) -> dict:
    """Write the two seed objects in that order, one server-second apart; return both puts."""
    prod = s3.put_object(Bucket=bucket, Key=_PROD_KEY, Body=_PROD_BODY, ContentType="text/plain")
    _after_second(s3, bucket, _last_modified(s3, bucket, _PROD_KEY, prod["VersionId"]))
    archive = s3.put_object(Bucket=bucket, Key=_ARCHIVE_KEY, Body=_ARCHIVE_BODY)
    return {"prod": prod, "archive": archive}


def _all_versions(s3, bucket: str, **kwargs) -> tuple[list, list]:
    """Every version and every delete marker, following KeyMarker/VersionIdMarker to the end."""
    versions: list = []
    markers: list = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, **kwargs):
        versions += page.get("Versions") or []
        markers += page.get("DeleteMarkers") or []
    return versions, markers


def _latest(s3, bucket: str) -> list:
    """The current version of each live key — the `Versions[?IsLatest]` selection."""
    return [v for v in _all_versions(s3, bucket)[0] if v["IsLatest"]]


def _error(fn) -> tuple[str, str, int, dict]:
    """(error code, message, HTTP status, x-amz-* headers) fn() raises; an AssertionError if it SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        meta = exc.response.get("ResponseMetadata", {})
        hdrs = {k: v for k, v in (meta.get("HTTPHeaders") or {}).items()
                if k in ("x-amz-delete-marker", "x-amz-version-id")}
        err = exc.response["Error"]
        return err["Code"], err["Message"], meta.get("HTTPStatusCode"), hdrs
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
