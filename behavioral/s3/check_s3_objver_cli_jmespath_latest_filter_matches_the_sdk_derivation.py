"""s3-objver-cli-jmespath-latest-filter-matches-the-sdk-derivation."""

from __future__ import annotations

import json
import subprocess

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "s3-objver-cli-jmespath-latest-filter-matches-the-sdk-derivation"
GROUP = "object-version-derivation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The CLI's `--query 'Versions[?IsLatest]'`, sorting LastModified as ISO-8601 strings, derives
    the same latest-version answer as the SDK's datetime-typed derivation — requiring IsLatest to
    render as a real JSON boolean and LastModified to sort chronologically as a string.
    """
    require_tools("aws")
    s3 = ctx.client("s3")
    bucket = _new_versioned_bucket(ctx, s3, "sim2real-scn-objver-cli-")
    puts = _seed_estate(s3, bucket)

    ctx.verify_account_safety()
    proc = subprocess.run(
        ["aws", "s3api", "list-object-versions", "--bucket", bucket, "--region", ctx.region,
         "--query", "Versions[?IsLatest]", "--output", "json"],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, f"the CLI call failed rc={proc.returncode}: {proc.stderr[-400:]}"
    rows = json.loads(proc.stdout)
    assert isinstance(rows, list) and len(rows) == 2, f"the filter must keep two rows; got {rows!r}"
    assert all(r.get("IsLatest") is True for r in rows), (
        f"the CLI must render IsLatest as a JSON boolean for the filter to work; got "
        f"{[r.get('IsLatest') for r in rows]!r}"
    )
    stamps = [r["LastModified"] for r in rows]
    assert all(isinstance(s, str) and s[:4].isdigit() and "T" in s for s in stamps), (
        f"LastModified must reach the CLI as an ISO-8601 string; got {stamps!r}"
    )
    newest = sorted(rows, key=lambda r: r["LastModified"])[-1]
    prod = next(r for r in rows if r["Key"] == _PROD_KEY)
    cli = (newest["Key"], newest["VersionId"], prod["Size"], prod["VersionId"])
    sdk_rows = _latest(s3, bucket)
    sdk_newest = max(sdk_rows, key=lambda v: v["LastModified"])
    sdk_prod = next(v for v in sdk_rows if v["Key"] == _PROD_KEY)
    sdk = (sdk_newest["Key"], sdk_newest["VersionId"], sdk_prod["Size"], sdk_prod["VersionId"])
    assert cli == sdk == (_ARCHIVE_KEY, puts["archive"]["VersionId"], len(_PROD_BODY),
                          puts["prod"]["VersionId"]), (
        f"the CLI string-sort route and the SDK datetime route must derive the same answer; CLI "
        f"{cli!r}, SDK {sdk!r}"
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
    """Delete every object VERSION and delete marker, then the bucket. A failed delete raises."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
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
