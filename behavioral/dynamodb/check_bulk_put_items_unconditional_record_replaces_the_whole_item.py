"""bulk-put-items-unconditional-record-replaces-the-whole-item."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-unconditional-record-replaces-the-whole-item"
GROUP = "bulk-put-items"
SERVICES = ["dynamodb", "s3"]

_DONE = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}


def _wait_s(ctx, want: float) -> float:
    """A wait of ``want`` seconds, shortened to what the runner budget still allows."""
    left = ctx.time_left()
    if left is None:
        return want
    return max(10.0, min(want, left - 20.0))


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version under ``bucket``, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            gone = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if gone:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": gone, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _status(ddb, arn: str) -> str:
    return ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"][
        "BulkOperationStatus"]


def _settle_operation(ddb, arn: str) -> None:
    """Cancel the bulk run if it is still going, and wait for it to stop writing."""
    state = _status(ddb, arn)
    if state not in _DONE and state != "CANCELLING":
        try:
            ddb.cancel_bulk_operation(BulkOperationArn=arn)
        except ClientError as exc:
            # The run can finish between the read and the cancel; a refusal then is expected.
            state = _status(ddb, arn)
            if exc.response["Error"]["Code"] != "ValidationException" or state not in _DONE:
                raise
    deadline = time.monotonic() + 600
    while state not in _DONE:
        if time.monotonic() > deadline:
            raise AssertionError(f"bulk operation still {state!r} at teardown")
        time.sleep(2)
        state = _status(ddb, arn)


def _until_done(ctx, ddb, arn: str) -> dict:
    deadline = time.monotonic() + _wait_s(ctx, 1200.0)
    pause = 2.0
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"bulk operation still {desc['BulkOperationStatus']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _read(ddb, table: str, pk: str, sk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}, "sk": {"S": sk}},
                        ConsistentRead=True).get("Item")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A bulk put record with no condition replaces the stored item with the same full key:
    attributes the record leaves out are gone, and an item sharing only the partition key stays.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpreplace-").lower()
    table = ctx.unique_name("sim2real-bpreplace-t-")

    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"},
                   {"AttributeName": "sk", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                              {"AttributeName": "sk", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    stored = {"pk": {"S": "acct-1"}, "sk": {"S": "profile"}, "tier": {"S": "gold"},
              "visits": {"N": "41"}, "labels": {"SS": ["a", "b"]}}
    sibling = {"pk": {"S": "acct-1"}, "sk": {"S": "settings"}, "theme": {"S": "dark"}}
    ddb.put_item(TableName=table, Item=stored)
    ddb.put_item(TableName=table, Item=sibling)

    replacement = {"pk": {"S": "acct-1"}, "sk": {"S": "profile"}, "nickname": {"S": "fern"}}
    fresh = {"pk": {"S": "acct-2"}, "sk": {"S": "profile"}, "tier": {"S": "silver"}}
    body = "".join(json.dumps({"Item": rec}, separators=(",", ":")) + "\n"
                   for rec in (replacement, fresh))
    s3.put_object(Bucket=bucket, Key="input/records.json", Body=body.encode())

    arn = ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()),
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "input/",
                              "InputFormat": "DYNAMODB_JSON"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "results",
                               "OutputType": ["ERROR"]},
    )["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(lambda a=arn: _settle_operation(ddb, a))

    done = _until_done(ctx, ddb, arn)
    summary = (done["BulkOperationStatus"], done.get("ProcessedItemCount"),
               done.get("FailedItemCount"))
    assert summary == ("COMPLETED", 2, 0), (
        f"(status, processed, failed) was {summary!r} with failure code "
        f"{done.get('FailureCode')!r}; expected ('COMPLETED', 2, 0)"
    )

    got = _read(ddb, table, "acct-1", "profile")
    assert got == replacement, (
        f"the overwritten item reads back as {got!r}; a record with no condition must replace the "
        f"whole item with {replacement!r}, dropping tier, visits and labels"
    )

    kept = _read(ddb, table, "acct-1", "settings")
    assert kept == sibling, (
        f"the item sharing only the partition key reads back as {kept!r}, expected {sibling!r}"
    )

    added = _read(ddb, table, "acct-2", "profile")
    assert added == fresh, f"the record for a new key reads back as {added!r}, expected {fresh!r}"

    pages = ddb.get_paginator("query").paginate(
        TableName=table, ConsistentRead=True, KeyConditionExpression="pk = :p",
        ExpressionAttributeValues={":p": {"S": "acct-1"}})
    sort_keys = sorted(i["sk"]["S"] for page in pages for i in page["Items"])
    assert sort_keys == ["profile", "settings"], (
        f"a query of the shared partition returned sort keys {sort_keys!r}, "
        "expected exactly ['profile', 'settings']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
