"""s3-objver-object-metadata-is-per-version."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-objver-object-metadata-is-per-version"
GROUP = "object-version-metadata"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Content-Type and user metadata belong to a VERSION, not a key: an overwrite with none does
    not inherit them from the version it replaced, and the replaced version keeps its own untouched.
    """
    s3 = ctx.client("s3")
    bucket = _new_versioned_bucket(ctx, s3, "sim2real-scn-objver-meta-")
    first = s3.put_object(Bucket=bucket, Key=_PROD_KEY, Body=_PROD_BODY, ContentType="text/plain",
                          Metadata={"owner": "ecommerce", "tier": "prod"})
    archive = s3.put_object(Bucket=bucket, Key=_ARCHIVE_KEY, Body=_ARCHIVE_BODY)
    second = s3.put_object(Bucket=bucket, Key=_PROD_KEY, Body=b"rewritten")

    h_arch = s3.head_object(Bucket=bucket, Key=_ARCHIVE_KEY, VersionId=archive["VersionId"])
    assert (h_arch.get("ContentType"), h_arch.get("Metadata")) == ("binary/octet-stream", {}), (
        f"a put with no Content-Type gets S3's default binary/octet-stream and no user metadata; got "
        f"{(h_arch.get('ContentType'), h_arch.get('Metadata'))!r}"
    )
    h_old = s3.head_object(Bucket=bucket, Key=_PROD_KEY, VersionId=first["VersionId"])
    assert (h_old.get("ContentType"), h_old.get("Metadata"), h_old.get("ContentLength")) == (
        "text/plain", {"owner": "ecommerce", "tier": "prod"}, len(_PROD_BODY)), (
        f"the first version keeps its own type, user metadata and size; got "
        f"{(h_old.get('ContentType'), h_old.get('Metadata'), h_old.get('ContentLength'))!r}"
    )
    h_cur = s3.head_object(Bucket=bucket, Key=_PROD_KEY)
    assert (h_cur.get("VersionId"), h_cur.get("ContentType"), h_cur.get("Metadata")) == (
        second["VersionId"], "binary/octet-stream", {}), (
        f"the overwrite set no type and no metadata, so the current version has neither — it does NOT "
        f"inherit them from the version it replaced; got "
        f"{(h_cur.get('VersionId'), h_cur.get('ContentType'), h_cur.get('Metadata'))!r}"
    )
    assert h_old.get("ServerSideEncryption") == "AES256" == h_cur.get("ServerSideEncryption"), (
        f"every version is SSE-S3 encrypted by the bucket default; got "
        f"{(h_old.get('ServerSideEncryption'), h_cur.get('ServerSideEncryption'))!r}"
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
