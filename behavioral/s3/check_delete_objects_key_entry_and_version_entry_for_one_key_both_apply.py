"""delete-objects-key-entry-and-version-entry-for-one-key-both-apply."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-key-entry-and-version-entry-for-one-key-both-apply"
GROUP = "batch-delete"
SERVICES = ["s3"]

_KEY = "reports/summary.csv"
_VERSION_ID = re.compile(r"[A-Za-z0-9._-]{1,1024}")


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
    """One DeleteObjects request holding a key-only entry and a version entry for the same key
    applies both: the named version is removed and a new delete marker becomes the latest.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeletingObjectVersions.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mixdel-").lower()[:63]
    # us-east-1 refuses an explicit LocationConstraint naming itself.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    _await_versioning(s3, bucket)

    older = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"a,b\n1,2\n")["VersionId"]
    newer = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"a,b\n3,4\n")["VersionId"]
    for vid in (older, newer):
        assert _VERSION_ID.fullmatch(vid), f"a put returned version id {vid!r}, which has no id shape"
    assert older != newer, "two puts of one key returned the same version id"

    answer = s3.delete_objects(Bucket=bucket, Delete={"Objects": [
        {"Key": _KEY}, {"Key": _KEY, "VersionId": newer}]})
    assert answer.get("Errors", []) == [], f"the mixed entries drew errors: {answer.get('Errors')!r}"
    deleted = answer.get("Deleted", [])
    assert len(deleted) == 2, f"two distinct entries gave {len(deleted)} result entries: {deleted!r}"
    by_kind = {("marker" if d.get("DeleteMarker") and "VersionId" not in d else "version"): d
               for d in deleted}
    assert set(by_kind) == {"marker", "version"}, f"expected one marker and one version result: {deleted!r}"
    assert by_kind["version"]["VersionId"] == newer, (
        f"the version entry reported {by_kind['version'].get('VersionId')!r}, not the version it named")
    marker = by_kind["marker"].get("DeleteMarkerVersionId")
    assert _VERSION_ID.fullmatch(marker or ""), f"the key-only entry reported marker id {marker!r}"
    assert marker not in (older, newer), "the new delete marker reused an object version's id"

    listing = s3.list_object_versions(Bucket=bucket, Prefix=_KEY)
    versions = [(v["VersionId"], v["IsLatest"]) for v in listing.get("Versions", [])]
    markers = [(m["VersionId"], m["IsLatest"]) for m in listing.get("DeleteMarkers", [])]
    assert versions == [(older, False)], (
        f"only the older version should remain, noncurrent; the listing shows {versions!r}")
    assert markers == [(marker, True)], f"expected the reported marker as latest, got {markers!r}"

    try:
        s3.head_object(Bucket=bucket, Key=_KEY, VersionId=newer)
        raise AssertionError("the version the batch removed still answers HeadObject")
    except ClientError as exc:
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        assert status == 404, f"HeadObject of the removed version answered {status!r}"

    s3.delete_object(Bucket=bucket, Key=_KEY, VersionId=marker)
    body = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert body == b"a,b\n1,2\n", f"with the marker gone the key reads {body!r}, not the older body"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
