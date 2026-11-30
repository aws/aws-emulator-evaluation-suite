"""s3-objver-paginated-version-listing-follows-key-and-version-markers."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-objver-paginated-version-listing-follows-key-and-version-markers"
GROUP = "object-version-derivation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListObjectVersions with MaxKeys=1 pages through versions and delete markers via
    NextKeyMarker/NextVersionIdMarker, one entry per page, reproducing the single-page listing
    exactly with no repeats."""
    s3 = ctx.client("s3")
    bucket = _new_versioned_bucket(ctx, s3, "sim2real-scn-objver-page-")
    _seed_estate(s3, bucket)
    s3.put_object(Bucket=bucket, Key=_PROD_KEY, Body=b"second revision")
    s3.delete_object(Bucket=bucket, Key=_ARCHIVE_KEY)

    whole = s3.list_object_versions(Bucket=bucket)
    want = sorted((v["Key"], v["VersionId"], v["IsLatest"]) for v in
                  (whole.get("Versions") or []) + (whole.get("DeleteMarkers") or []))
    assert len(want) == 4 and whole.get("IsTruncated") is False, (
        f"the estate is 2 archive entries (version + marker) and 2 prod versions; got {want!r}"
    )

    walked, pages, kwargs = [], 0, {}
    while True:
        page = s3.list_object_versions(Bucket=bucket, MaxKeys=1, **kwargs)
        pages += 1
        entries = (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
        assert len(entries) == 1, f"MaxKeys=1 must return one entry per page; page {pages} had {entries!r}"
        walked += [(e["Key"], e["VersionId"], e["IsLatest"]) for e in entries]
        if not page.get("IsTruncated"):
            break
        assert page.get("NextKeyMarker") and page.get("NextVersionIdMarker"), (
            f"a truncated version page must carry both NextKeyMarker and NextVersionIdMarker; page "
            f"{pages} carried {({k: page.get(k) for k in ('NextKeyMarker', 'NextVersionIdMarker')})!r}"
        )
        kwargs = {"KeyMarker": page["NextKeyMarker"], "VersionIdMarker": page["NextVersionIdMarker"]}
        assert pages < 10, f"the walk did not terminate; walked {walked!r}"
    assert pages == 4, f"four entries at MaxKeys=1 is four pages; walked {pages}"
    assert sorted(walked) == want and len(set(walked)) == 4, (
        f"the paged walk must reproduce the one-page listing exactly, no repeats; walked {walked!r}, "
        f"want {want!r}"
    )



#: The two seed objects: the first with a Content-Type derived from its .txt extension, the
#: second a bare put_object with no Content-Type, so S3's default applies.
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
    """Delete every object VERSION and delete marker, then the bucket. A failure raises."""
    import sys

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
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
    """Block until the server clock is strictly past `stamp`'s second; a bounded poll, not a sleep.
    The condition is read from the service, so it holds wherever Date and LastModified share a
    clock, and a clock that never advances fails at the deadline."""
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
    """Write the two seed objects in order, one server-second apart; return both puts."""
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
    """The current version of each live key (IsLatest)."""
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
