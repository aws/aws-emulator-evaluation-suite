"""s3-objver-latest-versions-name-the-most-recent-object-and-prod-data-facts."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-objver-latest-versions-name-the-most-recent-object-and-prod-data-facts"
GROUP = "object-version-derivation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """IsLatest versions name the newest key by LastModified; prod_data's Size and VersionId match.

    Derived values are compared with what PutObject returned and the body's byte length.
    """
    s3 = ctx.client("s3")
    bucket = _new_versioned_bucket(ctx, s3, "sim2real-scn-objver-drv-")
    puts = _seed_estate(s3, bucket)

    current = _latest(s3, bucket)
    assert sorted(v["Key"] for v in current) == [_ARCHIVE_KEY, _PROD_KEY], (
        f"each of the two keys must have exactly one IsLatest version; the listing flags "
        f"{[(v['Key'], v['VersionId']) for v in current]!r}"
    )
    newest = max(current, key=lambda v: v["LastModified"])
    stamps = sorted(v["LastModified"] for v in current)
    assert stamps[0] < stamps[1], (
        f"the two writes were a server-second apart, so their LastModified values must differ; the "
        f"listing reports {stamps!r}"
    )
    assert newest["Key"] == _ARCHIVE_KEY, (
        f"archive_data.txt was written after prod_data.txt, so it is the most recently modified "
        f"object; the max-LastModified derivation picked {newest['Key']!r}"
    )
    assert newest["VersionId"] == puts["archive"]["VersionId"], (
        f"the newest object's listed version id must be the one its PutObject returned, "
        f"{puts['archive']['VersionId']!r}; the listing reports {newest['VersionId']!r}"
    )
    prod = next(v for v in current if v["Key"] == _PROD_KEY)
    assert prod["Size"] == len(_PROD_BODY) == 37, (
        f"prod_data.txt's listed Size must be its byte length, {len(_PROD_BODY)}; got {prod['Size']!r}"
    )
    assert prod["VersionId"] == puts["prod"]["VersionId"], (
        f"prod_data.txt's listed version id must be the one its PutObject returned, "
        f"{puts['prod']['VersionId']!r}; the listing reports {prod['VersionId']!r}"
    )
    assert puts["prod"]["VersionId"] != puts["archive"]["VersionId"], (
        f"two writes to a versioned bucket must mint two distinct version ids; both are "
        f"{puts['prod']['VersionId']!r}"
    )


#: The two seed objects: the first written with an explicit Content-Type, the second without one.
_PROD_KEY = "prod_data.txt"
_PROD_BODY = b"Production data for e-commerce system"
_ARCHIVE_KEY = "archive_data.txt"
_ARCHIVE_BODY = b"Archived records from 2021 migration"

#: Bound on the server-clock barrier: LastModified has one-second resolution, so two writes in one
#: second tie; the barrier waits for the S3 server clock to pass the earlier write's second.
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
    """Delete every object VERSION and delete marker, then the bucket. Raises on any failure but NoSuchBucket."""
    import sys

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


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
    """Write prod_data then archive_data, one server-second apart; return both puts."""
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
    """The current version of each live key (`Versions[?IsLatest]`)."""
    return [v for v in _all_versions(s3, bucket)[0] if v["IsLatest"]]


def _error(fn) -> tuple[str, int, dict]:
    """(error code, HTTP status, x-amz-* headers) fn() raises; an AssertionError if it SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        meta = exc.response.get("ResponseMetadata", {})
        hdrs = {k: v for k, v in (meta.get("HTTPHeaders") or {}).items()
                if k in ("x-amz-delete-marker", "x-amz-version-id")}
        return exc.response["Error"]["Code"], meta.get("HTTPStatusCode"), hdrs
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
