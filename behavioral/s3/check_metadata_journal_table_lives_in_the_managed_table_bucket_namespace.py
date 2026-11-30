"""metadata-journal-table-lives-in-the-managed-table-bucket-namespace."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-journal-table-lives-in-the-managed-table-bucket-namespace"
GROUP = "metadata"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, reserve_s=90.0, floor_s=20.0):
    """Seconds a wait may take, leaving room for cleanup inside the check's budget."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - reserve_s)


def _configuration(s3, bucket):
    return s3.get_bucket_metadata_configuration(Bucket=bucket)[
        "GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"]


def _active_journal(ctx, s3, bucket):
    """Poll until the journal table reaches a terminal status; return the configuration."""
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        conf = _configuration(s3, bucket)
        status = conf["JournalTableConfigurationResult"]["TableStatus"]
        if status in ("ACTIVE", "FAILED"):
            return conf
        if time.monotonic() > deadline:
            raise AssertionError(f"journal table still {status!r} when the wait ran out")
        time.sleep(2)


def _remove_configuration(ctx, s3, bucket):
    """Delete the metadata configuration and wait until a read no longer finds it."""
    _teardown(lambda: s3.delete_bucket_metadata_configuration(Bucket=bucket),
              "MetadataConfigurationNotFound", "NoSuchBucket")()
    deadline = time.monotonic() + 60
    while True:
        try:
            _configuration(s3, bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "MetadataConfigurationNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"metadata configuration of {bucket} still readable after delete")
        time.sleep(2)


def _drop_namespace(tables, table_bucket_arn, namespace):
    """Delete the tables, then the namespace, that the configuration left in the table bucket."""
    try:
        for page in tables.get_paginator("list_tables").paginate(
            tableBucketARN=table_bucket_arn, namespace=namespace
        ):
            for table in page["tables"]:
                tables.delete_table(
                    tableBucketARN=table_bucket_arn, namespace=namespace, name=table["name"]
                )
        tables.delete_namespace(tableBucketARN=table_bucket_arn, namespace=namespace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bucket's metadata journal table, once active, is table `journal` in namespace b_<bucket>
    of the account's table bucket of type aws named aws-s3 (catalog s3tablescatalog/aws-s3),
    where S3 Tables serves the same table.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/metadata-tables-journal-table.html
    """
    s3 = ctx.client("s3")
    tables = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-mdj-")
    table_bucket_arn = f"arn:aws:s3tables:{ctx.region}:{ctx.account}:bucket/aws-s3"
    namespace = f"b_{bucket}"

    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # Deleting the configuration keeps its tables; they are dropped once it is gone.
    ctx.on_cleanup(lambda: _drop_namespace(tables, table_bucket_arn, namespace))
    s3.create_bucket_metadata_configuration(
        Bucket=bucket,
        MetadataConfiguration={
            "JournalTableConfiguration": {"RecordExpiration": {"Expiration": "DISABLED"}},
        },
    )
    ctx.on_cleanup(lambda: _remove_configuration(ctx, s3, bucket))

    conf = _active_journal(ctx, s3, bucket)
    journal = conf["JournalTableConfigurationResult"]
    assert journal["TableStatus"] == "ACTIVE", f"journal table ended {journal!r}"
    dest = conf["DestinationResult"]
    got = (dest["TableBucketType"], dest["TableBucketArn"], dest["TableNamespace"])
    assert got == ("aws", table_bucket_arn, namespace), (
        f"destination was {got!r}, expected the AWS managed table bucket aws-s3 and {namespace!r}"
    )
    assert journal["TableName"] == "journal", f"journal table is named {journal['TableName']!r}"

    served = tables.get_table(
        tableBucketARN=table_bucket_arn, namespace=namespace, name="journal"
    )
    assert served["tableARN"] == journal["TableArn"], (
        "S3 Tables serves b_<bucket>.journal under another ARN than the configuration reports"
    )
    assert served["namespace"] == [namespace], f"S3 Tables places it in {served['namespace']!r}"

    holder = tables.get_table_bucket(tableBucketARN=table_bucket_arn)
    catalog = f"s3tablescatalog/{holder['name']}"
    assert (catalog, holder.get("type")) == ("s3tablescatalog/aws-s3", "aws"), (
        f"the journal's table bucket gives catalog {catalog!r} and type {holder.get('type')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
