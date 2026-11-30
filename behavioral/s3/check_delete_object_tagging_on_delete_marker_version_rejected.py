"""delete-object-tagging-on-delete-marker-version-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-object-tagging-on-delete-marker-version-rejected"
GROUP = "object-tagging"
SERVICES = ["s3"]

_KEY = "invoices/march.json"
_TAGS = [{"Key": "retention-class", "Value": "audit"}]


def _refusal(fn) -> tuple:
    """The (code, message, HTTP status) ``fn`` is refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"]["Message"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"the tag delete was expected to be refused but succeeded: {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every version and delete marker, then the bucket."""
    try:
        pages = list(s3.get_paginator("list_object_versions").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for page in pages:
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteObjectTagging addressed to a delete marker's version is refused as a method a
    delete marker does not allow; the noncurrent version keeps its tags until it is addressed.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeleteMarker.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dmtag-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    version = s3.put_object(Bucket=bucket, Key=_KEY, Body=b'{"total": 42}',
                            Tagging="retention-class=audit")["VersionId"]
    marker = s3.delete_object(Bucket=bucket, Key=_KEY)
    assert marker.get("DeleteMarker") is True, f"a versioned delete answered {marker!r}"
    marker_id = marker["VersionId"]
    assert marker_id != version, "the delete marker reused the object's version id"

    code, message, status = _refusal(
        lambda: s3.delete_object_tagging(Bucket=bucket, Key=_KEY, VersionId=marker_id))
    assert (code, message) == ("MethodNotAllowed",
                               "The specified method is not allowed against this resource."), (
        f"deleting the tags of a delete marker version answered {(code, message)!r}"
    )
    assert status == 405, f"the refused tag delete answered HTTP {status!r}, expected 405"

    kept = s3.get_object_tagging(Bucket=bucket, Key=_KEY, VersionId=version)
    assert kept["TagSet"] == _TAGS, f"the noncurrent version's tags became {kept['TagSet']!r}"

    cleared = s3.delete_object_tagging(Bucket=bucket, Key=_KEY, VersionId=version)
    assert cleared.get("VersionId") == version, (
        f"the accepted tag delete named a different version (same: {cleared.get('VersionId') == version})"
    )
    after = s3.get_object_tagging(Bucket=bucket, Key=_KEY, VersionId=version)
    assert after["TagSet"] == [], f"the addressed version still carries {after['TagSet']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
