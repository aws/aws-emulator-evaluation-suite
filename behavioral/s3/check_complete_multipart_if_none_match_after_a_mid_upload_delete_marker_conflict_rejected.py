"""complete-multipart-if-none-match-after-a-mid-upload-delete-marker-conflict-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'complete-multipart-if-none-match-after-a-mid-upload-delete-marker-conflict-rejected'
GROUP = 'conditional-writes'
SERVICES = ['s3']

CONFLICT = (
    "The conditional request cannot succeed due to a conflicting operation against this resource."
)


def _await_versioned_writes(s3, bucket):
    """Write a probe until it gets a real version id: enabling versioning takes effect late."""
    for attempt in range(10):
        got = s3.put_object(Bucket=bucket, Key="probe/versioning", Body=b"probe").get("VersionId")
        if got and got != "null":
            return
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError(f"writes still get version id {got!r} after versioning was enabled")


def _version_id(value, what):
    """Return ``value`` once it has the documented form: URL-ready, at most 1024 bytes."""
    assert isinstance(value, str) and re.fullmatch(r"[!-~]{1,1024}", value), (
        f"{what} version id {value!r} is not a URL-ready string of 1 to 1024 bytes"
    )
    assert value != "null", f"{what} version id is 'null' in a versioning-enabled bucket"
    return value


def _teardown(undo, *not_found):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge_versioned(s3, bucket):
    """Abort open uploads, delete every version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            _teardown(lambda u=up: s3.abort_multipart_upload(
                Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"]), "NoSuchUpload")()
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _refusal_of(fn):
    """``(code, message, status)`` of the refusal; an accepted call raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was accepted, expected a refusal: {result!r}")


def _upload_one_part(ctx, s3, bucket, key, data):
    """Initiate an upload of ``key`` and send ``data`` as part 1."""
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(lambda u=upload_id: s3.abort_multipart_upload(
        Bucket=bucket, Key=key, UploadId=u), "NoSuchUpload"))
    assert isinstance(upload_id, str) and upload_id, f"upload id {upload_id!r}"
    etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                          Body=data)["ETag"]
    return upload_id, {"Parts": [{"PartNumber": 1, "ETag": etag}]}


def _history(s3, bucket, key):
    """``(version ids, delete-marker ids)`` recorded for exactly ``key``."""
    versions, markers = [], []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        versions += [v["VersionId"] for v in page.get("Versions", []) if v["Key"] == key]
        markers += [m["VersionId"] for m in page.get("DeleteMarkers", []) if m["Key"] == key]
    return versions, markers


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """In a versioned bucket a delete marker placed on the key while its upload is open makes the
    If-None-Match completion fail 409 ConditionalRequestConflict and add no version; a marker
    placed before the upload began does not.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpu-marker-").lower()
    where = {}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _purge_versioned(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    state = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert state == "Enabled", f"bucket versioning reads {state!r}, expected 'Enabled'"
    _await_versioned_writes(s3, bucket)

    # Control: the marker exists before the upload starts, so the completion has no conflict.
    before = "photos/before.jpg"
    s3.put_object(Bucket=bucket, Key=before, Body=b"first shot")
    s3.delete_object(Bucket=bucket, Key=before)
    before_id, before_parts = _upload_one_part(ctx, s3, bucket, before, b"second shot")
    ok = s3.complete_multipart_upload(Bucket=bucket, Key=before, UploadId=before_id,
                                      MultipartUpload=before_parts, IfNoneMatch="*")
    assert ok["ResponseMetadata"]["HTTPStatusCode"] == 200, f"control completion: {ok!r}"
    control_version = _version_id(ok.get("VersionId"), "the control completion's")
    current = s3.get_object(Bucket=bucket, Key=before)
    assert current["Body"].read() == b"second shot", "the control key does not hold its upload"
    assert current["VersionId"] == control_version, (
        "the control key's current version is not the one the completion created"
    )

    key = "photos/during.jpg"
    original = _version_id(
        s3.put_object(Bucket=bucket, Key=key, Body=b"first shot").get("VersionId"), "the original"
    )
    upload_id, parts = _upload_one_part(ctx, s3, bucket, key, b"second shot")
    marker = s3.delete_object(Bucket=bucket, Key=key)
    assert marker.get("DeleteMarker") is True, f"the delete created no marker: {marker!r}"
    marker_id = _version_id(marker.get("VersionId"), "the delete marker's")
    assert marker_id != original, "the delete marker reports the original version's id"

    got = _refusal_of(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload=parts, IfNoneMatch="*"))
    assert got == ("ConditionalRequestConflict", CONFLICT, 409), (
        f"completing after a mid-upload delete marker answered {got!r}"
    )

    versions, markers = _history(s3, bucket, key)
    assert versions == [original], (
        f"the key has {len(versions)} version(s) after the refusal, expected only the original"
    )
    assert markers == [marker_id], f"the key has {len(markers)} delete marker(s), expected 1"
    kept = s3.get_object(Bucket=bucket, Key=key, VersionId=original)["Body"].read()
    assert kept == b"first shot", f"the original version now holds {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
