"""delete-objects-naming-one-key-twice-writes-one-delete-marker."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-naming-one-key-twice-writes-one-delete-marker"
GROUP = "batch-delete"
SERVICES = ["s3"]

_KEY = "ledger/entry.txt"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every version and delete marker in ``bucket``, then the bucket itself."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _history(s3, bucket: str):
    """``(versions, delete markers)`` of ``_KEY`` as ``(VersionId, IsLatest)`` pairs."""
    got = s3.list_object_versions(Bucket=bucket, Prefix=_KEY)
    versions = [(v["VersionId"], v["IsLatest"]) for v in got.get("Versions", []) if v["Key"] == _KEY]
    markers = [(m["VersionId"], m["IsLatest"]) for m in got.get("DeleteMarkers", []) if m["Key"] == _KEY]
    return versions, markers


def _await_versioning(s3, bucket: str) -> None:
    """Put a probe key until S3 assigns it a version id; enabling versioning propagates briefly."""
    for attempt in range(10):
        vid = s3.put_object(Bucket=bucket, Key="probe/versioning", Body=b"probe").get("VersionId")
        if vid and vid != "null":
            return
        time.sleep(min(2.0 * (attempt + 1), 10.0))  # poll-interval: backoff while versioning propagates
    raise AssertionError("puts still received no version id after versioning was enabled")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A DeleteObjects request that names one key twice is applied once: one result entry and one
    delete marker for an unversioned entry, and one removal for a repeated version entry.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-twice-").lower()[:63]
    # us-east-1 refuses an explicit LocationConstraint naming itself.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    _await_versioning(s3, bucket)

    first = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"first body")["VersionId"]
    second = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"second body")["VersionId"]
    for vid in (first, second):
        assert re.fullmatch(r"[A-Za-z0-9._-]{1,1024}", vid), f"a put returned version id {vid!r}, which has no id shape"
    assert first != second, "two puts of one key returned the same version id"

    answer = s3.delete_objects(
        Bucket=bucket, Delete={"Objects": [{"Key": _KEY}, {"Key": _KEY}]})
    deleted = answer.get("Deleted", [])
    assert answer.get("Errors", []) == [], f"the doubled key drew errors: {answer.get('Errors')!r}"
    assert len(deleted) == 1, f"two entries for one key gave {len(deleted)} result entries: {deleted!r}"
    entry = deleted[0]
    assert entry["Key"] == _KEY and entry.get("DeleteMarker") is True, (
        f"the result entry is not a delete marker for {_KEY!r}: {entry!r}")
    marker = entry.get("DeleteMarkerVersionId", "")
    assert re.fullmatch(r"[A-Za-z0-9._-]{1,1024}", marker), f"delete marker id {marker!r} has no id shape"

    versions, markers = _history(s3, bucket)
    assert markers == [(marker, True)], (
        f"expected the one reported marker as latest, the listing shows {len(markers)} markers: {markers!r}")
    assert sorted(v for v, _ in versions) == sorted([first, second]) and not any(
        latest for _, latest in versions), f"both versions should remain noncurrent, got {versions!r}"

    try:
        s3.get_object(Bucket=bucket, Key=_KEY)
        raise AssertionError("a key behind a delete marker still served its body")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        assert got == ("NoSuchKey", "The specified key does not exist."), (
            f"reading the key behind the marker gave {got!r}")
    body = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=second)["Body"].read()
    assert body == b"second body", f"the newer version now reads {body!r}"

    answer = s3.delete_objects(Bucket=bucket, Delete={"Objects": [
        {"Key": _KEY, "VersionId": first}, {"Key": _KEY, "VersionId": first}]})
    deleted = answer.get("Deleted", [])
    assert answer.get("Errors", []) == [], f"the doubled version drew errors: {answer.get('Errors')!r}"
    assert [(d["Key"], d.get("VersionId")) for d in deleted] == [(_KEY, first)], (
        f"two entries for one version gave {len(deleted)} result entries: {deleted!r}")

    versions, markers = _history(s3, bucket)
    assert [v for v, _ in versions] == [second], (
        f"only the newer version should remain, the listing shows {len(versions)}: {versions!r}")
    assert markers == [(marker, True)], f"the delete marker changed to {markers!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
