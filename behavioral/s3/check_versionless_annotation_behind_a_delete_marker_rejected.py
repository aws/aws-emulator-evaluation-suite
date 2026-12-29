"""versionless-annotation-behind-a-delete-marker-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "versionless-annotation-behind-a-delete-marker-rejected"
GROUP = "annotations"
SERVICES = ["s3"]
VERSION_ID = re.compile(r"[A-Za-z0-9._-]{16,1024}")


def _drop(s3, bucket: str):
    """A cleanup deleting each object version and marker, then the bucket; NoSuchBucket is done."""

    def run_it() -> None:
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                    s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    return run_it


def _refusal(call) -> tuple:
    """(code, HTTP status, message) of the error ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return (exc.response["Error"].get("Code"), exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message"))
    raise AssertionError(f"the call was expected to be refused, but returned {result!r}")


def _names(s3, bucket: str, key: str, **version) -> list:
    """Sorted annotation names on ``key`` (or one of its versions), across all pages."""
    names = []
    pager = s3.get_paginator("list_object_annotations")
    for page in pager.paginate(Bucket=bucket, Key=key, **version):
        names.extend(entry["AnnotationName"] for entry in page.get("Annotations", []))
    return sorted(names)


def _assert_version_id(version, what: str) -> None:
    """Fail unless ``version`` is a real S3 version id, not empty and not the null version."""
    assert isinstance(version, str) and version != "null" and VERSION_ID.fullmatch(version), (
        f"{what} carries version id {version!r}"
    )


def _versioned_put(s3, bucket: str, key: str, body: bytes) -> str:
    """Write ``key`` until it gets a real version id: newly enabled versioning takes a moment."""
    for _ in range(10):
        version = s3.put_object(Bucket=bucket, Key=key, Body=body).get("VersionId", "null")
        if version != "null":
            _assert_version_id(version, "the object write")
            return version
        time.sleep(2)
    raise AssertionError("versioning was enabled, yet ten writes still got the null version id")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """While a delete marker is a key's current version, annotation calls that name no version are
    refused NoSuchKey and write nothing; writes and reads naming the data version work, and removing
    the marker lifts the refusal.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annmark-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "contracts/msa-2031.pdf"
    data_version = _versioned_put(s3, bucket, key, b"%PDF-1.7 signed")
    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="counterparty",
                             AnnotationPayload=b"example.com")

    marker = s3.delete_object(Bucket=bucket, Key=key)
    assert marker.get("DeleteMarker") is True, f"the plain DELETE answered {marker!r}"
    marker_version = marker.get("VersionId")
    _assert_version_id(marker_version, "the delete marker")
    assert marker_version != data_version, "the delete marker reused the data version's id"

    no_key = ("NoSuchKey", 404, "The specified key does not exist.")
    put_refused = _refusal(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="retention", AnnotationPayload=b"7y"))
    assert put_refused == no_key, f"a versionless PutObjectAnnotation behind the marker gave {put_refused!r}"
    get_refused = _refusal(lambda: s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="counterparty"))
    assert get_refused == no_key, f"a versionless GetObjectAnnotation behind the marker gave {get_refused!r}"
    list_refused = _refusal(lambda: s3.list_object_annotations(Bucket=bucket, Key=key))
    assert list_refused == no_key, f"a versionless ListObjectAnnotations behind the marker gave {list_refused!r}"

    # The data version under the marker still answers by its id, and the refused write left no trace.
    under = _names(s3, bucket, key, VersionId=data_version)
    assert under == ["counterparty"], f"the data version under the marker lists {under!r}"
    by_id = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="counterparty",
                                     VersionId=data_version)
    payload = by_id["AnnotationPayload"].read()
    assert payload == b"example.com", f"reading by version id returned {payload!r}"
    written = s3.put_object_annotation(Bucket=bucket, Key=key, VersionId=data_version,
                                       AnnotationName="jurisdiction", AnnotationPayload=b"NY")
    assert written["ObjectVersionId"] == data_version, (
        "a write naming the data version behind the marker landed on another version"
    )
    kept = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="jurisdiction",
                                    VersionId=data_version)
    assert kept["AnnotationPayload"].read() == b"NY", "the write by version id read back other bytes"

    s3.delete_object(Bucket=bucket, Key=key, VersionId=marker_version)
    accepted = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="retention", AnnotationPayload=b"7y")
    assert accepted["ObjectVersionId"] == data_version, (
        "with the marker removed the versionless write did not land on the data version"
    )
    now = _names(s3, bucket, key)
    assert now == ["counterparty", "jurisdiction", "retention"], (
        f"with the marker removed the key lists {now!r}"
    )
    read = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="retention")
    assert read["AnnotationPayload"].read() == b"7y", "the versionless write read back other bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
