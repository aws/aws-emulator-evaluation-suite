"""versionless-delete-object-tagging-behind-a-delete-marker-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "versionless-delete-object-tagging-behind-a-delete-marker-rejected"
GROUP = "object_tagging"
SERVICES = ["s3"]


def _failure(op) -> tuple:
    """HTTP status, error code and message raised by ``op``; if ``op`` succeeds the check fails."""
    try:
        res = op()
    except ClientError as exc:
        info = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], info["Code"], info.get("Message")
    raise AssertionError(f"a versionless tag removal behind a delete marker succeeded: {res!r}")


def _tags_of(s3, bucket: str, key: str, version: str) -> list:
    rows = s3.get_object_tagging(Bucket=bucket, Key=key, VersionId=version)["TagSet"]
    return sorted((r["Key"], r["Value"]) for r in rows)


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every version and marker, then the bucket; a NoSuchBucket answer means it is gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With no version id, DeleteObjectTagging acts on the current version; when that is a delete
    marker it is refused and the older data version keeps its tags until the marker is removed.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-vdtdm-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "renders/frame-0042.exr"
    original = s3.put_object(Bucket=bucket, Key=key, Body=b"EXR frame 42",
                             Tagging="stage=final&owner=lighting")
    kept_version = original["VersionId"]
    marker = s3.delete_object(Bucket=bucket, Key=key)
    assert marker.get("DeleteMarker") is True, f"the versionless delete returned {marker!r}"

    status, code, message = _failure(lambda: s3.delete_object_tagging(Bucket=bucket, Key=key))
    assert (code, message) == ("MethodNotAllowed",
                               "The specified method is not allowed against this resource."), (
        f"a versionless DeleteObjectTagging behind a delete marker gave {code!r}: {message!r}"
    )
    assert status == 405, f"the refusal came back with HTTP status {status!r}, not 405"
    tagged = [("owner", "lighting"), ("stage", "final")]
    after_refusal = _tags_of(s3, bucket, key, kept_version)
    assert after_refusal == tagged, f"the data version's tags after the refusal: {after_refusal!r}"

    # Removing the marker makes the data version current again; the identical call then succeeds.
    s3.delete_object(Bucket=bucket, Key=key, VersionId=marker["VersionId"])
    reply = s3.delete_object_tagging(Bucket=bucket, Key=key)
    assert reply.get("VersionId") == kept_version, (
        f"the versionless removal reported version {reply.get('VersionId')!r}, not the current one"
    )
    after_restore = _tags_of(s3, bucket, key, kept_version)
    assert after_restore == [], f"after the marker was gone the tags still read {after_restore!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
