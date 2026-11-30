"""put-object-tagging-on-delete-marker-version-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'put-object-tagging-on-delete-marker-version-rejected'
GROUP = 'versioning'
SERVICES = ['s3']

_NOT_ALLOWED = ("MethodNotAllowed", "The specified method is not allowed against this resource.", 405)


def _refusal(fn):
    """(code, message, HTTP status) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _purge_bucket(s3, bucket: str) -> None:
    """Remove each version and delete marker, then the bucket itself; NoSuchBucket counts as done."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Tagging a delete marker by its version id is refused 405 MethodNotAllowed and leaves the
    marker current, while tagging the hidden data version beneath it succeeds and reads back.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dm-tag-")
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _purge_bucket(s3, bucket))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "ledger/2024.txt"
    data_version = s3.put_object(Bucket=bucket, Key=key, Body=b"opening balance 100")["VersionId"]
    removal = s3.delete_object(Bucket=bucket, Key=key)
    assert removal.get("DeleteMarker") is True, f"an unversioned delete did not mint a marker: {removal!r}"
    marker_version = removal["VersionId"]
    assert marker_version != data_version, "the delete marker reused the data version's id"

    label = {"TagSet": [{"Key": "stage", "Value": "archived"}]}
    s3.put_object_tagging(Bucket=bucket, Key=key, VersionId=data_version, Tagging=label)
    read = s3.get_object_tagging(Bucket=bucket, Key=key, VersionId=data_version)
    assert read["TagSet"] == label["TagSet"], (
        f"the hidden data version's tag set reads {read['TagSet']!r}, expected {label['TagSet']!r}")

    got = _refusal(lambda: s3.put_object_tagging(
        Bucket=bucket, Key=key, VersionId=marker_version, Tagging=label))
    assert got == _NOT_ALLOWED, f"tagging the delete marker gave {got!r}, expected {_NOT_ALLOWED!r}"

    markers = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        markers += [m for m in page.get("DeleteMarkers", []) if m["Key"] == key]
    assert [(m["VersionId"] == marker_version, m["IsLatest"]) for m in markers] == [(True, True)], (
        f"after the refused tagging the key's markers are {markers!r}, expected the one current marker")

    body = s3.get_object(Bucket=bucket, Key=key, VersionId=data_version)["Body"].read()
    assert body == b"opening balance 100", f"the data version's bytes are {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
