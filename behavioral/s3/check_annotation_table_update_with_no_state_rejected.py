"""annotation-table-update-with-no-state-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-table-update-with-no-state-rejected"
GROUP = "metadata-configuration"
SERVICES = ["s3"]


def _refused(call):
    """Return (code, message) from a refused call; raise when the call is accepted."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the update was accepted: {answer!r}")


def _metadata(s3, bucket):
    body = s3.get_bucket_metadata_configuration(Bucket=bucket)
    return body["GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"]


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _until_journal_settles(ctx, s3, bucket, accept):
    """Re-read the configuration until the journal status is one of ``accept``."""
    stop = time.monotonic() + _cap(ctx, 240.0)
    while True:
        snapshot = _metadata(s3, bucket)
        journal = snapshot["JournalTableConfigurationResult"]
        if journal["TableStatus"] in accept:
            return snapshot
        assert journal["TableStatus"] != "FAILED", f"journal table reached FAILED: {journal!r}"
        assert time.monotonic() < stop, f"journal table still {journal['TableStatus']!r}"
        time.sleep(2)


def _remove_configuration(ctx, s3, bucket):
    try:
        _until_journal_settles(ctx, s3, bucket, {"ACTIVE", "FAILED"})
        s3.delete_bucket_metadata_configuration(Bucket=bucket)
    except ClientError as err:
        if err.response["Error"]["Code"] != "MetadataConfigurationNotFound":
            raise


def _remove_managed_tables(ctx, located):
    """The journal table and its namespace stay behind the configuration; delete them."""
    if not located:
        return
    s3t = ctx.client("s3tables")
    bucket_arn, ns = located["bucket_arn"], located["namespace"]
    try:
        names = [
            t["name"]
            for page in s3t.get_paginator("list_tables").paginate(
                tableBucketARN=bucket_arn, namespace=ns)
            for t in page["tables"]
        ]
        for name in names:
            s3t.delete_table(tableBucketARN=bucket_arn, namespace=ns, name=name)
        s3t.delete_namespace(tableBucketARN=bucket_arn, namespace=ns)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NotFoundException":
            raise


def _remove_bucket(s3, bucket):
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An annotation-table update whose body names no ConfigurationState is refused InvalidRequest
    on a bucket with a live metadata configuration and changes nothing; naming DISABLED succeeds.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UpdateBucketMetadataAnnotationTableConfiguration.html
    """
    s3 = ctx.client("s3")
    # The SDK refuses a body without the required member before sending it; this client sends it.
    raw = ctx.client("s3", config=Config(parameter_validation=False))
    bucket = ctx.unique_name("sim2real-annnostate-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 refuses a LocationConstraint naming itself
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    located: dict = {}
    ctx.on_cleanup(lambda: _remove_managed_tables(ctx, located))
    s3.create_bucket_metadata_configuration(
        Bucket=bucket,
        MetadataConfiguration={
            "JournalTableConfiguration": {"RecordExpiration": {"Expiration": "ENABLED", "Days": 7}}
        },
    )
    ctx.on_cleanup(lambda: _remove_configuration(ctx, s3, bucket))
    dest = _metadata(s3, bucket)["DestinationResult"]
    located["bucket_arn"] = dest["TableBucketArn"]
    located["namespace"] = dest["TableNamespace"]

    # A journal still CREATING refuses every update, so start from ACTIVE.
    settled = _until_journal_settles(ctx, s3, bucket, {"ACTIVE"})
    annotation_before = settled.get("AnnotationTableConfigurationResult")

    outcome = _refused(lambda: raw.update_bucket_metadata_annotation_table_configuration(
        Bucket=bucket, AnnotationTableConfiguration={}))
    assert outcome == ("InvalidRequest", "Request invalid"), (
        f"an update with no ConfigurationState answered {outcome!r}"
    )

    unchanged = _metadata(s3, bucket)
    assert unchanged.get("AnnotationTableConfigurationResult") == annotation_before, (
        f"the refused update moved the annotation entry from {annotation_before!r} to "
        f"{unchanged.get('AnnotationTableConfigurationResult')!r}"
    )
    assert unchanged["JournalTableConfigurationResult"]["TableStatus"] == "ACTIVE", (
        f"journal left ACTIVE after the refusal: {unchanged['JournalTableConfigurationResult']!r}"
    )

    raw.update_bucket_metadata_annotation_table_configuration(
        Bucket=bucket, AnnotationTableConfiguration={"ConfigurationState": "DISABLED"})
    stop = time.monotonic() + _cap(ctx, 60.0)
    while True:
        entry = _metadata(s3, bucket).get("AnnotationTableConfigurationResult") or {}
        if entry.get("ConfigurationState") == "DISABLED" or time.monotonic() > stop:
            break
        time.sleep(2)
    assert entry.get("ConfigurationState") == "DISABLED", (
        f"after the update naming DISABLED the annotation entry reads {entry!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
