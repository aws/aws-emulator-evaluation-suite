"""versioned-multipart-uploads-of-one-key-current-version-is-the-later-initiated."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'versioned-multipart-uploads-of-one-key-current-version-is-the-later-initiated'
GROUP = 'multipart-upload'
SERVICES = ['s3']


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


def _wipe_versioned_bucket(s3, bucket):
    """Abort open uploads, remove every version and marker, then the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            _teardown(lambda u=up: s3.abort_multipart_upload(
                Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"]), "NoSuchUpload")()
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _initiate(ctx, s3, bucket, key, chunk):
    """Open an upload of ``key`` with ``chunk`` as its single part."""
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(lambda u=upload_id: s3.abort_multipart_upload(
        Bucket=bucket, Key=key, UploadId=u), "NoSuchUpload"))
    assert isinstance(upload_id, str) and upload_id, f"upload id {upload_id!r}"
    etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                          Body=chunk)["ETag"]
    return upload_id, {"Parts": [{"PartNumber": 1, "ETag": etag}]}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """With versioning on, two uploads of one key each add a version, and the current version is
    the upload initiated later even when the earlier-initiated upload completes last.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpu-order-").lower()
    region_cfg = {}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        region_cfg["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **region_cfg)
    ctx.on_cleanup(_teardown(lambda: _wipe_versioned_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    status = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert status == "Enabled", f"versioning reads {status!r}, expected 'Enabled'"
    _await_versioned_writes(s3, bucket)

    key = "builds/artifact.tar"
    earlier_id, earlier_parts = _initiate(ctx, s3, bucket, key, b"build from the earlier upload")
    later_id, later_parts = _initiate(ctx, s3, bucket, key, b"build from the later upload")
    assert later_id != earlier_id, "both initiations returned the same upload id"

    later_done = s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=later_id,
                                              MultipartUpload=later_parts)
    earlier_done = s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=earlier_id,
                                                MultipartUpload=earlier_parts)
    later_version = _version_id(later_done.get("VersionId"), "the later completion's")
    earlier_version = _version_id(earlier_done.get("VersionId"), "the earlier completion's")
    assert later_version != earlier_version, "both completions report the same version id"

    current = s3.get_object(Bucket=bucket, Key=key)
    current_body = current["Body"].read()
    assert current_body == b"build from the later upload", (
        f"the current version holds {current_body!r}, expected the later-initiated upload's bytes"
    )
    assert current["VersionId"] == later_version, (
        "the current version is not the one the later-initiated upload created"
    )

    listed = {}
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        for v in page.get("Versions", []):
            if v["Key"] == key:
                listed[v["VersionId"]] = v["IsLatest"]
    assert listed == {later_version: True, earlier_version: False}, (
        f"versions of the key (id->IsLatest by role): "
        f"later={listed.get(later_version)!r} earlier={listed.get(earlier_version)!r} "
        f"count={len(listed)}"
    )
    older = s3.get_object(Bucket=bucket, Key=key, VersionId=earlier_version)["Body"].read()
    assert older == b"build from the earlier upload", (
        f"the earlier upload's version holds {older!r}"
    )
    uploads = [
        up["UploadId"]
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=key)
        for up in page.get("Uploads", [])
    ]
    assert uploads == [], f"{len(uploads)} upload(s) still open after both completions"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
