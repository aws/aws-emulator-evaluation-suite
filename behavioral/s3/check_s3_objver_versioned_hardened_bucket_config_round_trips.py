"""s3-objver-versioned-hardened-bucket-config-round-trips."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-objver-versioned-hardened-bucket-config-round-trips"
GROUP = "object-version-config"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Versioning, SSE-S3 and the public-access block read back as set: Status=Enabled without
    MFADelete, BucketKeyEnabled=false with SSE-C blocked by default, all four PAB flags true, and a
    new object is SSE-S3 encrypted and versioned."""
    s3 = ctx.client("s3")
    bucket = _new_versioned_bucket(ctx, s3, "sim2real-scn-objver-cfg-")
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    flags = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
             "RestrictPublicBuckets": True}
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=flags)
    ver = {k: v for k, v in s3.get_bucket_versioning(Bucket=bucket).items() if k != "ResponseMetadata"}
    assert ver == {"Status": "Enabled"}, (
        f"versioning must read back exactly Status=Enabled, with MFADelete OMITTED because it was never "
        f"set; got {ver!r}"
    )
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"one encryption rule; got {rules!r}"
    assert rules[0]["ApplyServerSideEncryptionByDefault"] == {"SSEAlgorithm": "AES256"}, (
        f"the default must be SSE-S3 with no KMS key id; got {rules[0]!r}"
    )
    assert rules[0].get("BucketKeyEnabled") is False, (
        f"BucketKeyEnabled was not set and must read back false, not absent; got {rules[0]!r}"
    )
    assert rules[0].get("BlockedEncryptionTypes") == {"EncryptionType": ["SSE-C"]}, (
        f"a new bucket's encryption rule reports SSE-C as blocked by default; got {rules[0]!r}"
    )
    pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    assert pab == flags, f"all four public-access flags must read back true; got {pab!r}"
    put = s3.put_object(Bucket=bucket, Key=_PROD_KEY, Body=_PROD_BODY)
    assert put.get("ServerSideEncryption") == "AES256" and put.get("VersionId"), (
        f"a write into the configured bucket is SSE-S3 encrypted and versioned; got "
        f"{({k: put.get(k) for k in ('ServerSideEncryption', 'VersionId')})!r}"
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
    """Delete every object VERSION and delete marker, then the bucket. Raises unless already gone."""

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
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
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
