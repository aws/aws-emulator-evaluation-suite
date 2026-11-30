"""metadata-annotation-table-enable-without-role-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-annotation-table-enable-without-role-rejected"
GROUP = "metadata"
SERVICES = ["s3"]

_NO_ROLE = (
    "InvalidRequest",
    "When AnnotationTableConfiguration is set to ENABLED, Role must be specified. "
    "Specify a valid Role ARN, and then try again.",
)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _metadata(s3, bucket: str) -> dict:
    got = s3.get_bucket_metadata_configuration(Bucket=bucket)
    return got["GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"]


def _wait_active(ctx, s3, bucket: str, part: str) -> dict:
    """Poll ``part`` of the metadata configuration until its table is ACTIVE; FAILED or the
    deadline raises with the last status."""
    deadline = time.monotonic() + max(30.0, min(900.0, (ctx.time_left() or 900.0) - 120.0))
    while True:
        section = _metadata(s3, bucket).get(part) or {}
        status = section.get("TableStatus")
        if status == "ACTIVE":
            return section
        if status == "FAILED" or time.monotonic() >= deadline:
            raise AssertionError(f"{part} table status is {status!r}: {section.get('Error')!r}")
        time.sleep(2)


def _drop_metadata(ctx, s3, bucket: str) -> None:
    """Delete the metadata configuration, wait until it is gone, then delete the tables and the
    namespace it left in the AWS managed table bucket, which outlive the configuration."""
    try:
        destination = _metadata(s3, bucket)["DestinationResult"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("MetadataConfigurationNotFound", "NoSuchBucket"):
            return
        raise
    s3.delete_bucket_metadata_configuration(Bucket=bucket)
    deadline = time.monotonic() + 30
    while True:
        try:
            _metadata(s3, bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "MetadataConfigurationNotFound":
                break
            raise
        if time.monotonic() >= deadline:
            raise AssertionError("the metadata configuration still reads back after its delete")
        time.sleep(2)
    tables = ctx.client("s3tables")
    table_bucket = destination["TableBucketArn"]
    namespace = destination["TableNamespace"]
    try:
        for page in tables.get_paginator("list_tables").paginate(
                tableBucketARN=table_bucket, namespace=namespace):
            for table in page["tables"]:
                tables.delete_table(tableBucketARN=table_bucket, namespace=namespace,
                                    name=table["name"])
        tables.delete_namespace(tableBucketARN=table_bucket, namespace=namespace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Enabling a bucket's annotation table for the first time without a Role is refused
    InvalidRequest and leaves it DISABLED, while setting it DISABLED needs no Role.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UpdateBucketMetadataAnnotationTableConfiguration.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annotate-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.create_bucket_metadata_configuration(Bucket=bucket, MetadataConfiguration={
        "JournalTableConfiguration": {"RecordExpiration": {"Expiration": "DISABLED"}}})
    ctx.on_cleanup(lambda: _drop_metadata(ctx, s3, bucket))
    # Updates are refused while the journal table is still being created.
    _wait_active(ctx, s3, bucket, "JournalTableConfigurationResult")

    before = _metadata(s3, bucket).get("AnnotationTableConfigurationResult")
    assert before == {"ConfigurationState": "DISABLED"}, (
        f"before the enable the annotation table entry reads {before!r}"
    )

    got = _refusal(lambda: s3.update_bucket_metadata_annotation_table_configuration(
        Bucket=bucket, AnnotationTableConfiguration={"ConfigurationState": "ENABLED"}))
    assert got == _NO_ROLE, f"enabling the annotation table without a Role was refused as {got!r}"

    annotation = _metadata(s3, bucket).get("AnnotationTableConfigurationResult")
    assert annotation == {"ConfigurationState": "DISABLED"}, (
        f"after the refused enable the annotation table entry reads {annotation!r}"
    )

    # Legal neighbour: the same update asking for DISABLED needs no Role and is accepted.
    s3.update_bucket_metadata_annotation_table_configuration(
        Bucket=bucket, AnnotationTableConfiguration={"ConfigurationState": "DISABLED"})
    after = _metadata(s3, bucket)
    assert after.get("AnnotationTableConfigurationResult") == {"ConfigurationState": "DISABLED"}, (
        f"after DISABLED without a Role the entry reads {after.get('AnnotationTableConfigurationResult')!r}"
    )
    journal = after["JournalTableConfigurationResult"]["TableStatus"]
    assert journal == "ACTIVE", f"the annotation updates moved the journal table to {journal!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
