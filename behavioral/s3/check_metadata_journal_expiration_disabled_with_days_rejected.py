"""metadata-journal-expiration-disabled-with-days-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-journal-expiration-disabled-with-days-rejected"
GROUP = "metadata-journal"
SERVICES = ["s3"]

_EXPECTED_REFUSAL = (
    "InvalidRequest",
    "When RecordExpiration is set to DISABLED, the Days value must not be specified. "
    "Either set RecordExpiration to ENABLED, or remove the Days value, and then try again.",
)


def _refusal(call):
    """(Code, Message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _journal(s3, bucket: str) -> dict:
    answer = s3.get_bucket_metadata_configuration(Bucket=bucket)
    return answer["GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"][
        "JournalTableConfigurationResult"
    ]


def _wait_journal(ctx, s3, bucket: str, want, what: str) -> dict:
    """Poll the journal table until ``want(journal)`` holds, bounded by the check's time left."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 90.0)
    last = None
    while True:
        last = _journal(s3, bucket)
        if want(last):
            return last
        if last.get("TableStatus") == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last journal read {last!r}")
        time.sleep(2)


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_configuration(s3, bucket: str) -> None:
    try:
        s3.delete_bucket_metadata_configuration(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("MetadataConfigurationNotFound", "NoSuchBucket"):
            raise


def _drop_managed_tables(ctx, bucket: str) -> None:
    """Remove the tables and namespace the configuration left in the AWS managed table bucket."""
    tables = ctx.client("s3tables")
    table_bucket = f"arn:aws:s3tables:{ctx.region}:{ctx.account}:bucket/aws-s3"
    namespace = f"b_{bucket}"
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
    """A journal table update that disables record expiration but still names Days is refused and
    leaves the stored expiration as it was; enabling with Days, then disabling without, both apply.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/metadata-tables-expire-journal-table-records.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-journal-exp-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    ctx.on_cleanup(lambda: _drop_managed_tables(ctx, bucket))
    s3.create_bucket_metadata_configuration(
        Bucket=bucket,
        MetadataConfiguration={
            "JournalTableConfiguration": {"RecordExpiration": {"Expiration": "ENABLED", "Days": 30}}
        },
    )
    ctx.on_cleanup(lambda: _drop_configuration(s3, bucket))
    active = _wait_journal(
        ctx, s3, bucket, lambda j: j.get("TableStatus") == "ACTIVE", "the journal table ACTIVE"
    )
    assert active["RecordExpiration"] == {"Expiration": "ENABLED", "Days": 30}, (
        f"the journal table was created with expiration {active['RecordExpiration']!r}"
    )

    got = _refusal(
        lambda: s3.update_bucket_metadata_journal_table_configuration(
            Bucket=bucket,
            JournalTableConfiguration={"RecordExpiration": {"Expiration": "DISABLED", "Days": 7}},
        )
    )
    assert got == _EXPECTED_REFUSAL, f"DISABLED with Days answered {got!r}, expected {_EXPECTED_REFUSAL!r}"
    unchanged = _journal(s3, bucket)["RecordExpiration"]
    assert unchanged == {"Expiration": "ENABLED", "Days": 30}, (
        f"the refused update changed the stored expiration to {unchanged!r}"
    )

    s3.update_bucket_metadata_journal_table_configuration(
        Bucket=bucket,
        JournalTableConfiguration={"RecordExpiration": {"Expiration": "ENABLED", "Days": 7}},
    )
    _wait_journal(
        ctx, s3, bucket,
        lambda j: j.get("RecordExpiration") == {"Expiration": "ENABLED", "Days": 7},
        "the journal expiration ENABLED for 7 days",
    )

    s3.update_bucket_metadata_journal_table_configuration(
        Bucket=bucket,
        JournalTableConfiguration={"RecordExpiration": {"Expiration": "DISABLED"}},
    )
    disabled = _wait_journal(
        ctx, s3, bucket,
        lambda j: j.get("RecordExpiration", {}).get("Expiration") == "DISABLED",
        "the journal expiration DISABLED",
    )
    assert "Days" not in disabled["RecordExpiration"], (
        f"disabling expiration without Days stored {disabled['RecordExpiration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
