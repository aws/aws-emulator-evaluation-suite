"""metadata-table-v1-calls-on-a-v2-configuration-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-table-v1-calls-on-a-v2-configuration-rejected"
GROUP = "metadata-configuration"
SERVICES = ["s3"]

_JOURNAL = {"JournalTableConfiguration": {"RecordExpiration": {"Expiration": "DISABLED"}}}


def _gone_on(fn, *codes: str) -> None:
    """Run ``fn``; only the listed not-found ``codes`` mean there was nothing to remove."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    usable = cap_s if left is None else min(cap_s, left - 60.0)
    return time.monotonic() + max(15.0, usable)


def _configuration(s3, bucket: str) -> dict:
    return s3.get_bucket_metadata_configuration(Bucket=bucket)["GetBucketMetadataConfigurationResult"][
        "MetadataConfigurationResult"
    ]


def _settled_journal(ctx, s3, bucket: str) -> dict:
    """The journal table result once it has left CREATING, read through the V2 Get."""
    deadline = _deadline(ctx, 240.0)
    while True:
        journal = _configuration(s3, bucket)["JournalTableConfigurationResult"]
        if journal["TableStatus"] != "CREATING":
            return journal
        if time.monotonic() > deadline:
            raise AssertionError(f"the journal table was still CREATING: {journal!r}")
        time.sleep(2)


def _removed(ctx, s3, bucket: str) -> tuple:
    """(Code, Message) the V2 Get answers once the configuration is gone, polled to that state."""
    deadline = _deadline(ctx, 120.0)
    while True:
        try:
            still = _configuration(s3, bucket)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the V2 configuration was still readable after its Delete: {still!r}")
        time.sleep(2)


def _drop_metadata(ctx, s3, tables, bucket: str, found: dict):
    """Delete the V2 configuration, then the journal table it wrote into the managed table bucket."""

    def undo() -> None:
        try:
            found.update(_configuration(s3, bucket))
            _settled_journal(ctx, s3, bucket)
            s3.delete_bucket_metadata_configuration(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("MetadataConfigurationNotFound", "NoSuchBucket"):
                raise
        destination = found.get("DestinationResult")
        table = found.get("JournalTableConfigurationResult", {}).get("TableName")
        if destination and table:
            _gone_on(
                lambda: tables.delete_table(
                    tableBucketARN=destination["TableBucketArn"],
                    namespace=destination["TableNamespace"],
                    name=table,
                ),
                "NotFoundException",
            )

    return undo


def _refusal(fn) -> tuple:
    """(HTTP status, Code, Message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return status, err.get("Code"), err.get("Message")
    raise AssertionError(f"the V1 call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a bucket holding a V2 metadata configuration, the V1 Get and Delete metadata table calls
    are refused, and the V1 Delete leaves the V2 configuration and its journal table in place.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketMetadataTableConfiguration.html
    """
    s3 = ctx.client("s3")
    tables = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-mdv1v2-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _gone_on(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    found: dict = {}
    s3.create_bucket_metadata_configuration(Bucket=bucket, MetadataConfiguration=_JOURNAL)
    ctx.on_cleanup(_drop_metadata(ctx, s3, tables, bucket, found))
    found.update(_configuration(s3, bucket))
    before = _settled_journal(ctx, s3, bucket)
    assert before["TableStatus"] == "ACTIVE", f"the journal table settled as {before!r}"
    table_arn_shape = (
        rf"^arn:aws[a-z-]*:s3tables:{re.escape(ctx.region)}:{re.escape(ctx.account)}:bucket/.+/table/.+$"
    )
    assert re.match(table_arn_shape, before["TableArn"]), (
        f"the ACTIVE journal table's TableArn is not an s3tables table ARN in this Region and "
        f"account: {before['TableArn']!r}"
    )
    destination = found["DestinationResult"]

    for v1_op, v2_op, call in (
        (
            "GetBucketMetadataTableConfiguration",
            "GetBucketMetadataConfiguration",
            lambda: s3.get_bucket_metadata_table_configuration(Bucket=bucket),
        ),
        (
            "DeleteBucketMetadataTableConfiguration",
            "DeleteBucketMetadataConfiguration",
            lambda: s3.delete_bucket_metadata_table_configuration(Bucket=bucket),
        ),
    ):
        status, code, message = _refusal(call)
        assert (status, code) == (405, "V1APIsNotAllowed"), (
            f"the V1 {v1_op} on a V2 configuration answered {status!r} {code!r}, expected 405 "
            f"V1APIsNotAllowed"
        )
        assert f"V2 {v2_op} API operation" in (message or ""), (
            f"the V1 {v1_op} refusal should point to the V2 {v2_op} operation; it said {message!r}"
        )

    after = _configuration(s3, bucket)["JournalTableConfigurationResult"]
    assert (after["TableStatus"], after["TableArn"]) == ("ACTIVE", before["TableArn"]), (
        f"after the refused V1 Delete the V2 journal read {after!r}, before it read {before!r}"
    )
    table = tables.get_table(
        tableBucketARN=destination["TableBucketArn"],
        namespace=destination["TableNamespace"],
        name=before["TableName"],
    )
    assert table["tableARN"] == before["TableArn"], (
        "after the refused V1 Delete the journal table read through S3 Tables has ARN "
        f"{table['tableARN']!r}, not the configuration's {before['TableArn']!r}"
    )

    # The V2 Delete, the supported path, does remove it.
    s3.delete_bucket_metadata_configuration(Bucket=bucket)
    missing = _removed(ctx, s3, bucket)
    assert missing == ("MetadataConfigurationNotFound", "The metadata configuration was not found"), (
        f"the V2 Get after the V2 Delete answered {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
