"""versioning-configuration-without-status-rejected-on-enabled-bucket."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "versioning-configuration-without-status-rejected-on-enabled-bucket"
GROUP = "versioning"
SERVICES = ["s3"]

_CODE = "IllegalVersioningConfigurationException"
_MESSAGE = "The Versioning element must be specified"
_VERSION_ID = re.compile(r"[!-~]{1,1024}")


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge(s3, bucket: str) -> None:
    """Delete each version and delete marker the bucket holds, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _refused(fn):
    """The (code, status, message) a refused call carries; an accepted call is a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Message"]
    raise AssertionError(f"S3 accepted the versioning body: {answer!r}")


def _await_versions(ctx, s3, bucket: str, key: str, count: int) -> list:
    """Poll ListObjectVersions until ``key`` shows ``count`` versions; raise on timeout."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        seen = []
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
            seen.extend(v["VersionId"] for v in page.get("Versions", []) if v["Key"] == key)
        if len(seen) == count:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{key!r} never showed {count} versions; last listing {seen!r}")
        time.sleep(1.0)


def _write_minted(ctx, s3, bucket: str, key: str, body: bytes) -> tuple:
    """PutObject until it returns a minted VersionId while enabled versioning propagates.

    Returns (version id, whether an earlier write stored the null version); raises on timeout.
    """
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else max(5.0, min(300.0, left - 60.0)))
    wrote_null = False
    while True:
        version_id = s3.put_object(Bucket=bucket, Key=key, Body=body).get("VersionId")
        if version_id is not None and version_id != "null":
            assert isinstance(version_id, str) and _VERSION_ID.fullmatch(version_id), (
                f"PutObject returned VersionId {version_id!r}, not a URL-ready token of 1-1024 chars")
            return version_id, wrote_null
        wrote_null = True
        if time.monotonic() > deadline:
            raise AssertionError(f"PutObject on the enabled bucket kept returning VersionId {version_id!r}")
        time.sleep(2.0)


def _read_version(s3, bucket: str, key: str, version_id: str) -> bytes:
    """GetObject of one version, retried on NoSuchKey while newly enabled versioning propagates."""
    for attempt in range(8):
        try:
            return s3.get_object(Bucket=bucket, Key=key, VersionId=version_id)["Body"].read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchKey" or attempt == 7:
                raise
        time.sleep(min(2.0 ** attempt * 0.5, 8.0))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """On a versioning-enabled bucket, a body naming only MFADelete is refused
    IllegalVersioningConfigurationException and writes keep minting versions; Suspended is accepted.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-venabled-").lower()[:63]
    key = "reports/daily.csv"
    extra = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(_teardown(lambda b=bucket: _purge(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    v1, null_before = _write_minted(ctx, s3, bucket, key, b"day,1\n")

    got = _refused(lambda: s3.put_bucket_versioning(
        Bucket=bucket, VersioningConfiguration={"MFADelete": "Disabled"}))
    assert got == (_CODE, 400, _MESSAGE), f"an MFADelete-only body was refused with {got!r}"

    state = s3.get_bucket_versioning(Bucket=bucket)
    assert state.get("Status") == "Enabled" and "MFADelete" not in state, (
        f"after the refusal GetBucketVersioning reported {state.get('Status')!r}/{state.get('MFADelete')!r}")
    v2, null_between = _write_minted(ctx, s3, bucket, key, b"day,2\n")
    assert v2 != v1, f"a write after the refusal returned the first write's VersionId {v2!r}"
    expected = [v1, v2] + (["null"] if null_before or null_between else [])
    seen = _await_versions(ctx, s3, bucket, key, len(expected))
    assert sorted(seen) == sorted(expected), f"versions listed {seen!r}, expected {expected!r}"
    old = _read_version(s3, bucket, key, v1)
    assert old == b"day,1\n", f"the first version reads back {old!r}"

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Suspended"})
    paused = s3.get_bucket_versioning(Bucket=bucket)
    assert paused.get("Status") == "Suspended", f"Status Suspended read back {paused.get('Status')!r}"
    v3 = s3.put_object(Bucket=bucket, Key=key, Body=b"day,3\n")
    assert "VersionId" not in v3, (
        f"a write on the suspended bucket returned VersionId {v3.get('VersionId')!r}, expected none")
    seen = _await_versions(ctx, s3, bucket, key, 3)
    assert sorted(seen) == sorted([v1, v2, "null"]), (
        f"after suspending, versions are {seen!r}; the two minted ids must remain beside null")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
