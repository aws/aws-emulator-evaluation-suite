"""s3-objver-version-id-marker-without-key-marker-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-objver-version-id-marker-without-key-marker-rejected"
GROUP = "object-version-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListObjectVersions rejects a lone VersionIdMarker but accepts a lone KeyMarker.

    The version cursor is a (key, version) PAIR; a version id alone does not locate a position, so S3
    refuses it outright, while a key alone unambiguously does and is accepted.
    """
    s3 = ctx.client("s3")
    bucket = _new_versioned_bucket(ctx, s3, "sim2real-scn-objver-vmk-")
    puts = _seed_estate(s3, bucket)

    code, status, message = _error(lambda: s3.list_object_versions(
        Bucket=bucket, VersionIdMarker=puts["archive"]["VersionId"]))
    assert (code, status) == ("InvalidArgument", 400), (
        f"a VersionIdMarker without a KeyMarker must be refused InvalidArgument/400; got {(code, status)!r}"
    )
    assert message == _VERSION_ID_MARKER_WITHOUT_KEY_MARKER_MESSAGE, (
        f"expected message {_VERSION_ID_MARKER_WITHOUT_KEY_MARKER_MESSAGE!r}; got {message!r}"
    )
    resumed = s3.list_object_versions(Bucket=bucket, KeyMarker=_ARCHIVE_KEY,
                                      VersionIdMarker=puts["archive"]["VersionId"])
    keys = [(v["Key"], v["VersionId"]) for v in resumed.get("Versions") or []]
    assert keys == [(_PROD_KEY, puts["prod"]["VersionId"])], (
        f"positive control: resuming after (archive_data.txt, its version) yields only prod_data.txt; "
        f"got {keys!r}"
    )

    # The asymmetric neighbour: a lone KeyMarker (no VersionIdMarker) names a complete resume
    # position by itself, so S3 accepts it where a lone VersionIdMarker is refused above.
    by_key_alone = s3.list_object_versions(Bucket=bucket, KeyMarker=_ARCHIVE_KEY)
    keys_alone = [(v["Key"], v["VersionId"]) for v in by_key_alone.get("Versions") or []]
    assert keys_alone == [(_PROD_KEY, puts["prod"]["VersionId"])], (
        f"a lone KeyMarker must be accepted and resume after {_ARCHIVE_KEY!r}; got {keys_alone!r}"
    )


#: The two seed objects this check writes, byte-for-byte: the first
#: through a BucketDeployment (which sets Content-Type from the .txt extension), the second through a
#: custom-resource Lambda's bare put_object a few seconds later (no Content-Type, so S3's default).
_PROD_KEY = "prod_data.txt"
_PROD_BODY = b"Production data for e-commerce system"
_ARCHIVE_KEY = "archive_data.txt"
_ARCHIVE_BODY = b"Archived records from 2021 migration"

#: The exact message S3 returns for a VersionIdMarker given with no KeyMarker (confirmed by replay).
_VERSION_ID_MARKER_WITHOUT_KEY_MARKER_MESSAGE = "A version-id marker cannot be specified without a key marker."

#: Bound on the server-clock barrier. LastModified has one-second resolution, so two writes inside one
#: second TIE and "the most recently modified object" stops being decidable; the barrier waits for the
#: S3 server's own clock to pass the earlier write's second. Seconds in practice.
_CLOCK_DEADLINE_S = 30.0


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
    try:
        fn()
    except ClientError as exc:
        meta = exc.response.get("ResponseMetadata", {})
        return exc.response["Error"]["Code"], meta.get("HTTPStatusCode"), exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
