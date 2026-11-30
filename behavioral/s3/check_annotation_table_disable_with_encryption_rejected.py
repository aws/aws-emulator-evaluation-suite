"""annotation-table-disable-with-encryption-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-table-disable-with-encryption-rejected"
GROUP = "metadata-configuration"
SERVICES = ["s3"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was accepted, answering {out!r}")


def _result(s3, bucket):
    return s3.get_bucket_metadata_configuration(Bucket=bucket)[
        "GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"]


def _bounded(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 45.0))


def _journal_active(ctx, s3, bucket):
    """Poll until the journal table is ACTIVE; FAILED or the deadline fails the check."""
    deadline = time.monotonic() + _bounded(ctx, 180.0)
    while True:
        result = _result(s3, bucket)
        status = result["JournalTableConfigurationResult"]["TableStatus"]
        if status == "ACTIVE":
            return result
        assert status != "FAILED", f"the journal table failed: {result['JournalTableConfigurationResult']!r}"
        assert time.monotonic() < deadline, f"the journal table is still {status!r}"
        time.sleep(2)


def _drop_configuration(ctx, s3, bucket):
    """Delete the configuration once its journal table has left CREATING."""
    deadline = time.monotonic() + _bounded(ctx, 120.0)
    try:
        while _result(s3, bucket)["JournalTableConfigurationResult"]["TableStatus"] == "CREATING":
            if time.monotonic() > deadline:
                raise AssertionError(f"the journal table of {bucket} stayed CREATING")
            time.sleep(2)
        s3.delete_bucket_metadata_configuration(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "MetadataConfigurationNotFound":
            raise


def _drop_tables(ctx, where):
    """Delete the tables and namespace the configuration wrote: they outlive the configuration."""
    if not where:
        return
    tables = ctx.client("s3tables")
    arn, namespace = where["arn"], where["namespace"]
    try:
        for page in tables.get_paginator("list_tables").paginate(
                tableBucketARN=arn, namespace=namespace):
            for table in page["tables"]:
                tables.delete_table(tableBucketARN=arn, namespace=namespace, name=table["name"])
        tables.delete_namespace(tableBucketARN=arn, namespace=namespace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _drop_bucket(s3, bucket):
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Disabling a bucket's metadata annotation table while also passing an encryption setting is
    refused with InvalidRequest and changes nothing; the same disable without encryption is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UpdateBucketMetadataAnnotationTableConfiguration.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annenc-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    where: dict = {}
    ctx.on_cleanup(lambda: _drop_tables(ctx, where))
    s3.create_bucket_metadata_configuration(
        Bucket=bucket,
        MetadataConfiguration={
            "JournalTableConfiguration": {"RecordExpiration": {"Expiration": "ENABLED", "Days": 7}}
        },
    )
    ctx.on_cleanup(lambda: _drop_configuration(ctx, s3, bucket))
    destination = _result(s3, bucket)["DestinationResult"]
    where.update(arn=destination["TableBucketArn"], namespace=destination["TableNamespace"])

    before = _journal_active(ctx, s3, bucket)
    before_annotation = before.get("AnnotationTableConfigurationResult")

    got = _refusal(lambda: s3.update_bucket_metadata_annotation_table_configuration(
        Bucket=bucket,
        AnnotationTableConfiguration={
            "ConfigurationState": "DISABLED",
            "EncryptionConfiguration": {"SseAlgorithm": "AES256"},
        },
    ))
    assert got == (
        "InvalidRequest",
        "When you're disabling an annotation table, you can't change its encryption "
        "configuration. To disable the annotation table, remove the encryption configuration "
        "from the request, and then try again.",
    ), f"disabling with an encryption setting answered {got!r}"

    after = _result(s3, bucket)
    assert after.get("AnnotationTableConfigurationResult") == before_annotation, (
        f"the refused update changed the annotation table from {before_annotation!r} "
        f"to {after.get('AnnotationTableConfigurationResult')!r}"
    )

    s3.update_bucket_metadata_annotation_table_configuration(
        Bucket=bucket, AnnotationTableConfiguration={"ConfigurationState": "DISABLED"})
    final = _result(s3, bucket)
    state = (final.get("AnnotationTableConfigurationResult") or {}).get("ConfigurationState")
    assert state == "DISABLED", f"after the accepted disable the annotation table is {state!r}"
    assert final["JournalTableConfigurationResult"]["TableStatus"] == "ACTIVE", (
        f"the journal table left ACTIVE: {final['JournalTableConfigurationResult']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
