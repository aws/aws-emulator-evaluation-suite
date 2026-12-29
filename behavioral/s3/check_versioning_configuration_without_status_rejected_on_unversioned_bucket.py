"""versioning-configuration-without-status-rejected-on-unversioned-bucket."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "versioning-configuration-without-status-rejected-on-unversioned-bucket"
GROUP = "versioning"
SERVICES = ["s3"]

_NO_STATUS = ("IllegalVersioningConfigurationException", "The Versioning element must be specified")
_VERSION_ID = re.compile(r"[!-~]{1,1024}")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket itself."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn):
    """(code, HTTP status, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"]["Message"])
    raise AssertionError(f"the versioning request was accepted: {result!r}")


def _version_ids(s3, bucket: str, key: str) -> list:
    """Every VersionId ListObjectVersions reports for exactly ``key``."""
    ids = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        ids.extend(v["VersionId"] for v in page.get("Versions", []) if v["Key"] == key)
    return ids


def _versions_until(ctx, s3, bucket: str, key: str, settled) -> list:
    """Poll the key's version ids until ``settled(ids)`` holds; raise when the wait runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        ids = _version_ids(s3, bucket, key)
        if settled(ids):
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"ListObjectVersions for {key!r} never settled; last saw {ids!r}")
        time.sleep(1.0)


def _put_until_minted(ctx, s3, bucket: str, key: str, body: bytes) -> str:
    """PutObject until it returns a minted VersionId while newly enabled versioning propagates."""
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else max(5.0, min(300.0, left - 60.0)))
    while True:
        minted = s3.put_object(Bucket=bucket, Key=key, Body=body).get("VersionId")
        if minted is not None and minted != "null":
            assert isinstance(minted, str) and _VERSION_ID.fullmatch(minted), (
                f"PutObject returned VersionId {minted!r}, not a URL-ready token of 1-1024 chars")
            return minted
        if time.monotonic() > deadline:
            raise AssertionError(f"PutObject on the enabled bucket kept returning VersionId {minted!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A VersioningConfiguration with no Status is refused IllegalVersioningConfigurationException
    and leaves a never-versioned bucket unversioned; the same bucket accepts Status Enabled.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-vnostatus-").lower()[:63]
    key = "ledger/entry.txt"
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    first = s3.put_object(Bucket=bucket, Key=key, Body=b"first")
    assert "VersionId" not in first, f"an unversioned bucket's PutObject returned {first.get('VersionId')!r}"

    for body in ({}, {"MFADelete": "Disabled"}):
        got = _refusal(lambda c=body: s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration=c))
        assert got == (_NO_STATUS[0], 400, _NO_STATUS[1]), (
            f"VersioningConfiguration {body!r} without Status was refused with {got!r}")

    state = s3.get_bucket_versioning(Bucket=bucket)
    assert "Status" not in state and "MFADelete" not in state, (
        f"after the refusals GetBucketVersioning reported {state.get('Status')!r}/{state.get('MFADelete')!r}")
    second = s3.put_object(Bucket=bucket, Key=key, Body=b"second")
    assert "VersionId" not in second, f"PutObject after the refusals returned {second.get('VersionId')!r}"
    ids = _versions_until(ctx, s3, bucket, key, lambda v: v == ["null"])
    assert ids == ["null"], f"the overwrite left versions {ids!r}, expected the one null version"
    content = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert content == b"second", f"the unversioned overwrite reads back {content!r}"

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    enabled = s3.get_bucket_versioning(Bucket=bucket)
    assert enabled.get("Status") == "Enabled", f"Status Enabled read back {enabled.get('Status')!r}"
    minted = _put_until_minted(ctx, s3, bucket, key, b"third")
    ids = _versions_until(ctx, s3, bucket, key, lambda v: len(v) == 2)
    assert sorted(ids) == sorted(["null", minted]), (
        f"after enabling, versions are {ids!r}; expected the null version and the minted one")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
