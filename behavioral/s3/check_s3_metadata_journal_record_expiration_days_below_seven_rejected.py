"""s3-metadata-journal-record-expiration-days-below-seven-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-metadata-journal-record-expiration-days-below-seven-rejected"
GROUP = "metadata-tables"
SERVICES = ["s3"]

_DAYS_RULE = (
    "InvalidRequest",
    "When RecordExpiration is set to ENABLED, the Days value must be specified. This value must "
    "be a whole number from 7 to 2147483647. Specify a valid Days value, and then try again.",
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an accepted call raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was accepted, answering {result!r}")


def _journal(s3, bucket: str) -> dict:
    got = s3.get_bucket_metadata_configuration(Bucket=bucket)
    return got["GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"][
        "JournalTableConfigurationResult"
    ]


def _await_active(s3, bucket: str, budget_s: float) -> dict:
    """Poll the journal table until ACTIVE; raise on FAILED or when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        journal = _journal(s3, bucket)
        if journal["TableStatus"] == "ACTIVE":
            return journal
        assert journal["TableStatus"] != "FAILED", f"journal table failed: {journal!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"journal table not ACTIVE after {budget_s:.0f}s: {journal!r}")
        time.sleep(2)


def _drop_metadata_namespace(ctx, bucket: str) -> None:
    """Remove the bucket's namespace and tables from the AWS managed table bucket, which outlive
    the metadata configuration."""
    tables = ctx.client("s3tables")
    arn = f"arn:aws:s3tables:{ctx.region}:{ctx.account}:bucket/aws-s3"
    namespace = f"b_{bucket}"
    try:
        names = [
            t["name"]
            for page in tables.get_paginator("list_tables").paginate(
                tableBucketARN=arn, namespace=namespace
            )
            for t in page["tables"]
        ]
        for name in names:
            tables.delete_table(tableBucketARN=arn, namespace=namespace, name=name)
        tables.delete_namespace(tableBucketARN=arn, namespace=namespace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _drop_configuration(s3, bucket: str) -> None:
    try:
        s3.delete_bucket_metadata_configuration(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("MetadataConfigurationNotFound", "NoSuchBucket"):
            raise


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A journal table's RecordExpiration Days must be a whole number from 7: Days 6 is refused
    and leaves expiration DISABLED, while Days 7 and 2147483647 are accepted and read back.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UpdateBucketMetadataJournalTableConfiguration.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-journaldays-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    ctx.on_cleanup(lambda: _drop_metadata_namespace(ctx, bucket))
    s3.create_bucket_metadata_configuration(
        Bucket=bucket,
        MetadataConfiguration={
            "JournalTableConfiguration": {"RecordExpiration": {"Expiration": "DISABLED"}}
        },
    )
    ctx.on_cleanup(lambda: _drop_configuration(s3, bucket))
    # Journal updates are refused until the table leaves CREATING.
    journal = _await_active(s3, bucket, max(30.0, min(300.0, ctx.time_left() / 3)))
    assert journal["RecordExpiration"] == {"Expiration": "DISABLED"}, (
        f"new journal table RecordExpiration {journal['RecordExpiration']!r}, expected DISABLED"
    )

    got = _refusal(
        lambda: s3.update_bucket_metadata_journal_table_configuration(
            Bucket=bucket,
            JournalTableConfiguration={"RecordExpiration": {"Expiration": "ENABLED", "Days": 6}},
        )
    )
    assert got == _DAYS_RULE, f"Days 6 answered {got!r}, expected {_DAYS_RULE!r}"
    after_refusal = _journal(s3, bucket)["RecordExpiration"]
    assert after_refusal == {"Expiration": "DISABLED"}, (
        f"after the refused Days 6 the journal reads {after_refusal!r}, expected it unchanged"
    )

    for days in (7, 2147483647):
        s3.update_bucket_metadata_journal_table_configuration(
            Bucket=bucket,
            JournalTableConfiguration={"RecordExpiration": {"Expiration": "ENABLED", "Days": days}},
        )
        read = _journal(s3, bucket)["RecordExpiration"]
        assert read == {"Expiration": "ENABLED", "Days": days}, (
            f"after Days {days} the journal reads {read!r}, expected ENABLED with {days} days"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
