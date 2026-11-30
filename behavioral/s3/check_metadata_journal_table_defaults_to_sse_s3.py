"""metadata-journal-table-defaults-to-sse-s3."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-journal-table-defaults-to-sse-s3"
GROUP = "metadata"
SERVICES = ["s3"]


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _gone(fn, *codes: str):
    """Run a delete, treating only the resource's own not-found codes as already done."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _drop_tables(tables, bucket_arn: str, namespace: str) -> None:
    """Remove the tables and namespace S3 Metadata left in the managed table bucket."""
    try:
        for page in tables.get_paginator("list_tables").paginate(
            tableBucketARN=bucket_arn, namespace=namespace
        ):
            for t in page.get("tables", []):
                tables.delete_table(tableBucketARN=bucket_arn, namespace=namespace, name=t["name"])
        tables.delete_namespace(tableBucketARN=bucket_arn, namespace=namespace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _journal_active(s3, bucket: str, budget_s: float) -> dict:
    """The metadata configuration once its journal table reaches ACTIVE; FAILED raises."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = s3.get_bucket_metadata_configuration(Bucket=bucket)[
            "GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"]
        status = last["JournalTableConfigurationResult"]["TableStatus"]
        if status == "ACTIVE":
            return last
        assert status != "FAILED", f"the journal table failed: {last!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"the journal table did not become ACTIVE in {budget_s:.0f}s: {last!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A metadata configuration created with no journal encryption setting yields a journal table
    that S3 Tables reports as encrypted with SSE-S3 (AES256) and no KMS key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_MetadataTableEncryptionConfiguration.html
    """
    s3 = ctx.client("s3")
    tables = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-mjenc-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    managed = f"arn:aws:s3tables:{ctx.region}:{ctx.account}:bucket/aws-s3"
    ctx.on_cleanup(lambda: _drop_tables(tables, managed, f"b_{bucket}"))

    s3.create_bucket_metadata_configuration(
        Bucket=bucket,
        MetadataConfiguration={
            "JournalTableConfiguration": {"RecordExpiration": {"Expiration": "DISABLED"}},
        },
    )
    ctx.on_cleanup(lambda: _gone(
        lambda: s3.delete_bucket_metadata_configuration(Bucket=bucket),
        "MetadataConfigurationNotFound", "NoSuchBucket"))

    result = _journal_active(s3, bucket, max(30.0, _time_left(ctx) - 90.0))
    dest = result["DestinationResult"]
    journal = result["JournalTableConfigurationResult"]
    assert dest["TableBucketArn"] == managed, f"the journal landed in {dest['TableBucketArn']!r}"
    assert dest["TableNamespace"] == f"b_{bucket}", f"the namespace is {dest['TableNamespace']!r}"

    enc = tables.get_table_encryption(
        tableBucketARN=dest["TableBucketArn"], namespace=dest["TableNamespace"],
        name=journal["TableName"],
    )["encryptionConfiguration"]
    assert enc.get("sseAlgorithm") == "AES256", f"the journal table encryption is {enc!r}"
    assert "kmsKeyArn" not in enc, f"a default-encrypted journal table names a KMS key: {enc!r}"

    listed = {
        t["name"]
        for page in tables.get_paginator("list_tables").paginate(
            tableBucketARN=dest["TableBucketArn"], namespace=dest["TableNamespace"])
        for t in page.get("tables", [])
    }
    assert journal["TableName"] in listed, (
        f"S3 Tables lists {sorted(listed)!r} under the namespace, not {journal['TableName']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
