"""restore-status-in-listings-follows-the-restored-version."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-status-in-listings-follows-the-restored-version"
GROUP = "storage_classes"
SERVICES = ["s3"]


def _empty_and_drop(s3, bucket: str) -> None:
    """Delete every version and marker in ``bucket``, then the bucket; only NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _versions(s3, bucket: str, prefix: str, **extra) -> dict:
    """Map version id to its ListObjectVersions entry, across every page."""
    found = {}
    for page in s3.get_paginator("list_object_versions").paginate(
        Bucket=bucket, Prefix=prefix, **extra
    ):
        for entry in page.get("Versions", []):
            found[entry["VersionId"]] = entry
    return found


def _wait_for(read, what: str, budget_s: float = 60.0):
    """Return ``read()`` once it is truthy; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not appear within {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """RestoreObject on one noncurrent GLACIER version puts RestoreStatus on that version alone,
    and ListObjectVersions shows it only when OptionalObjectAttributes asks for it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rstlist-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    prefix = "ledger/"
    archived_key = f"{prefix}archive.dat"
    plain_key = f"{prefix}plain.dat"
    older = s3.put_object(Bucket=bucket, Key=archived_key, Body=b"first archived generation",
                          StorageClass="GLACIER")["VersionId"]
    newer = s3.put_object(Bucket=bucket, Key=archived_key, Body=b"second archived generation",
                          StorageClass="GLACIER")["VersionId"]
    plain = s3.put_object(Bucket=bucket, Key=plain_key, Body=b"standard bytes")["VersionId"]

    asked = {"OptionalObjectAttributes": ["RestoreStatus"]}
    before = _wait_for(lambda: (lambda v: v if len(v) == 3 else None)(
        _versions(s3, bucket, prefix, **asked)), "all three versions in ListObjectVersions")
    flagged_before = sorted(e["Key"] for e in before.values() if "RestoreStatus" in e)
    assert flagged_before == [], (
        f"versions never restored already carry RestoreStatus: {flagged_before!r}"
    )
    assert before[older].get("StorageClass") == "GLACIER", (
        f"the older version lists storage class {before[older].get('StorageClass')!r}, not GLACIER"
    )

    resp = s3.restore_object(Bucket=bucket, Key=archived_key, VersionId=older,
                             RestoreRequest={"Days": 1, "GlacierJobParameters": {"Tier": "Standard"}})
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"RestoreObject on a never-restored version answered HTTP {status}, not 202"

    # HeadObject and the listing are read in turn until both report the same restore state, so a
    # restore that completes between two reads is read again rather than graded mid-transition.
    deadline = time.monotonic() + 60.0
    while True:
        head_restore = s3.head_object(Bucket=bucket, Key=archived_key, VersionId=older).get("Restore")
        listed = _versions(s3, bucket, prefix, **asked)
        restore_status = listed.get(older, {}).get("RestoreStatus")
        if head_restore and restore_status is not None and (
            restore_status.get("IsRestoreInProgress") == ('ongoing-request="true"' in head_restore)
        ):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"HeadObject Restore {head_restore!r} and the listed RestoreStatus "
                f"{restore_status!r} did not report the same restore state within 60s"
            )
        time.sleep(2)

    in_progress = restore_status["IsRestoreInProgress"]
    assert isinstance(in_progress, bool), (
        f"IsRestoreInProgress is {type(in_progress).__name__}, not a boolean"
    )
    assert ("RestoreExpiryDate" in restore_status) == (not in_progress), (
        f"RestoreExpiryDate presence disagrees with IsRestoreInProgress={in_progress!r}: "
        f"{sorted(restore_status)!r}"
    )
    assert "RestoreStatus" not in listed[newer], (
        f"the current version, which was never restored, lists {listed[newer].get('RestoreStatus')!r}"
    )
    assert "RestoreStatus" not in listed[plain], (
        f"the STANDARD object lists RestoreStatus {listed[plain].get('RestoreStatus')!r}"
    )

    unasked = _versions(s3, bucket, prefix)
    flagged_unasked = sorted(e["Key"] for e in unasked.values() if "RestoreStatus" in e)
    assert flagged_unasked == [], (
        f"a listing without OptionalObjectAttributes still carries RestoreStatus: {flagged_unasked!r}"
    )

    current = s3.list_objects_v2(Bucket=bucket, Prefix=prefix, **asked).get("Contents", [])
    by_key = {o["Key"]: o for o in current}
    assert sorted(by_key) == [archived_key, plain_key], (
        f"ListObjectsV2 returned keys {sorted(by_key)!r}"
    )
    assert "RestoreStatus" not in by_key[archived_key], (
        "ListObjectsV2 shows the current, unrestored version with RestoreStatus "
        f"{by_key[archived_key].get('RestoreStatus')!r}"
    )
    current_head = s3.head_object(Bucket=bucket, Key=archived_key)
    assert current_head["VersionId"] == newer and "Restore" not in current_head, (
        f"HeadObject on the key reads a restore of {current_head.get('Restore')!r} "
        f"on version id of length {len(current_head['VersionId'])}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
