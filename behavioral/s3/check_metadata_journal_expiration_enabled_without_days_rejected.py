"""metadata-journal-expiration-enabled-without-days-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-journal-expiration-enabled-without-days-rejected"
GROUP = "metadata-configuration"
SERVICES = ["s3"]

_DAYS_REQUIRED_MSG = (
    "When RecordExpiration is set to ENABLED, the Days value must be specified. This value must "
    "be a whole number from 7 to 2147483647. Specify a valid Days value, and then try again."
)


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted, expected a refusal: {result!r}")


def _journal_once_active(s3, bucket: str, budget_s: float):
    """Poll GetBucketMetadataConfiguration until the journal table is ACTIVE; return its result."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        cfg = s3.get_bucket_metadata_configuration(Bucket=bucket)
        result = cfg["GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"]
        last = result.get("JournalTableConfigurationResult")
        status = (last or {}).get("TableStatus")
        if status == "ACTIVE":
            return result
        if status == "FAILED":
            raise AssertionError(
                f"journal table reached terminal status FAILED; error {last.get('Error')!r}"
            )
        if time.monotonic() > deadline:
            raise AssertionError(f"journal table not ACTIVE within {budget_s:.0f}s; last {last!r}")
        time.sleep(2)


def _drop_metadata(ctx, s3, bucket: str) -> None:
    """Delete the configuration, then the tables and namespace it wrote to, which outlive it."""
    try:
        result = s3.get_bucket_metadata_configuration(Bucket=bucket)[
            "GetBucketMetadataConfigurationResult"
        ]["MetadataConfigurationResult"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "MetadataConfigurationNotFound":
            return
        raise
    s3.delete_bucket_metadata_configuration(Bucket=bucket)
    dest = result.get("DestinationResult") or {}
    table_bucket, namespace = dest.get("TableBucketArn"), dest.get("TableNamespace")
    if not (table_bucket and namespace):
        raise AssertionError(f"metadata configuration named no destination to clean up: {dest!r}")
    tables = ctx.client("s3tables")
    try:
        for page in tables.get_paginator("list_tables").paginate(
            tableBucketARN=table_bucket, namespace=namespace
        ):
            for table in page.get("tables", []):
                tables.delete_table(tableBucketARN=table_bucket, namespace=namespace, name=table["name"])
        tables.delete_namespace(tableBucketARN=table_bucket, namespace=namespace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A journal table whose record expiration is ENABLED with no Days is refused and creates no
    metadata configuration; the same request with Days 7 is accepted and reads back as 7 days.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RecordExpiration.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mdjexp-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    no_days = {"JournalTableConfiguration": {"RecordExpiration": {"Expiration": "ENABLED"}}}
    got = _rejection(lambda: s3.create_bucket_metadata_configuration(
        Bucket=bucket, MetadataConfiguration=no_days
    ))
    assert got == ("InvalidRequest", _DAYS_REQUIRED_MSG), f"ENABLED with no Days gave {got!r}"

    absent = _rejection(lambda: s3.get_bucket_metadata_configuration(Bucket=bucket))
    assert absent == ("MetadataConfigurationNotFound", "The metadata configuration was not found"), (
        f"after the refused create, GetBucketMetadataConfiguration gave {absent!r}"
    )

    seven = {"JournalTableConfiguration": {"RecordExpiration": {"Expiration": "ENABLED", "Days": 7}}}
    s3.create_bucket_metadata_configuration(Bucket=bucket, MetadataConfiguration=seven)
    ctx.on_cleanup(lambda: _drop_metadata(ctx, s3, bucket))

    result = _journal_once_active(s3, bucket, max(30.0, min(240.0, _time_left(ctx) - 90.0)))
    expiration = result["JournalTableConfigurationResult"]["RecordExpiration"]
    assert expiration == {"Expiration": "ENABLED", "Days": 7}, (
        f"the accepted journal configuration reads back as {expiration!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
