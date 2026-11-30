"""s3-objver-list-versions-of-an-absent-bucket-rejected-nosuchbucket."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-objver-list-versions-of-an-absent-bucket-rejected-nosuchbucket"
GROUP = "object-version-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListObjectVersions on an absent bucket is NoSuchBucket/404; marker-pair validation runs first.

    A typo in the bucket name must be a hard 404, not an empty version list read as "no objects" —
    unless the request is independently malformed, rejected before S3 even looks for the bucket.
    """
    s3 = ctx.client("s3")
    bucket = _new_versioned_bucket(ctx, s3, "sim2real-scn-objver-nsb-")
    puts = _seed_estate(s3, bucket)
    absent = bucket + "-absent"

    code, status, message = _error(lambda: s3.list_object_versions(Bucket=absent))
    assert (code, status) == _NO_SUCH_BUCKET, (
        f"listing versions of an absent bucket must be NoSuchBucket/404; got {(code, status)!r}"
    )
    assert message == _NO_SUCH_BUCKET_MESSAGE, (
        f"expected message {_NO_SUCH_BUCKET_MESSAGE!r}; got {message!r}"
    )

    # The neighbouring edge, confirmed by replay: a VersionIdMarker with no KeyMarker is rejected
    # as InvalidArgument even on an absent bucket, so request-shape validation runs BEFORE the
    # bucket-existence check, not after it.
    code2, status2, message2 = _error(lambda: s3.list_object_versions(
        Bucket=absent, VersionIdMarker=puts["archive"]["VersionId"]))
    assert (code2, status2) == ("InvalidArgument", 400), (
        f"a dangling VersionIdMarker must be rejected before bucket existence is checked; "
        f"got {(code2, status2)!r}"
    )
    assert message2 == _VERSION_ID_MARKER_WITHOUT_KEY_MARKER_MESSAGE, (
        f"expected message {_VERSION_ID_MARKER_WITHOUT_KEY_MARKER_MESSAGE!r}; got {message2!r}"
    )

    vids = sorted(v["VersionId"] for v in _latest(s3, bucket))
    assert vids == sorted([puts["prod"]["VersionId"], puts["archive"]["VersionId"]]), (
        f"positive control: the real bucket lists both current versions; got {vids!r}"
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

#: S3's refusal of a bucket that does not exist, as real S3 returns it.
_NO_SUCH_BUCKET = ("NoSuchBucket", 404)
_NO_SUCH_BUCKET_MESSAGE = "The specified bucket does not exist"

#: The exact message S3 returns for a VersionIdMarker given with no KeyMarker (confirmed by replay).
_VERSION_ID_MARKER_WITHOUT_KEY_MARKER_MESSAGE = "A version-id marker cannot be specified without a key marker."


def _new_versioned_bucket(ctx, s3, prefix: str, *, versioned: bool = True) -> str:
    """A uniquely-named, tagged bucket, versioning enabled, whose empty-and-delete teardown is registered at once."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is the one region-pinned case: S3 refuses a LocationConstraint naming it.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real-behav", "Value": "true"}]})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket. A failed delete raises."""
    from botocore.exceptions import ClientError

    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            result = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
            errors = result.get("Errors") or []
            if errors:
                raise AssertionError(f"delete_objects failed for {bucket}: {errors!r}")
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


def _error(fn) -> tuple[str, int, str]:
    """(error code, HTTP status, error message) fn() raises; an AssertionError if it SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        meta = exc.response.get("ResponseMetadata", {})
        return exc.response["Error"]["Code"], meta.get("HTTPStatusCode"), exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
