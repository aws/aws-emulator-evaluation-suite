"""bulk-put-items-keeps-local-and-global-indexes-in-step."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-keeps-local-and-global-indexes-in-step"
GROUP = "bulk-put-items"
SERVICES = ["dynamodb", "s3"]

_DONE = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_LSI = "by-score"
_GSI = "by-region"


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


def _index_keys(ddb, table: str, index: str, name: str, value: str) -> list:
    """Every item a query of ``index`` returns for ``name = value``, in the order it returned them."""
    pages = ddb.get_paginator("query").paginate(
        TableName=table, IndexName=index, KeyConditionExpression="#k = :v",
        ExpressionAttributeNames={"#k": name}, ExpressionAttributeValues={":v": {"S": value}})
    return [item for page in pages for item in page["Items"]]


def _gsi_until(ctx, ddb, table: str, region: str, want: set) -> list:
    """Poll the global index for ``region`` until its (pk, sk) set equals ``want``."""
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        items = _index_keys(ddb, table, _GSI, "region", region)
        if {(i["pk"]["S"], i["sk"]["S"]) for i in items} == want:
            return items
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the {_GSI} index holds {items!r} for region {region!r}, expected keys {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Bulk put writes reach a local and a global secondary index: items without the index key stay
    out of it, projections hold only the keys, and an overwrite dropping the key leaves the index.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Considerations.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpindex-").lower()
    table = ctx.unique_name("sim2real-bpindex-t-")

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
                              {"AttributeName": "sk", "AttributeType": "S"},
                              {"AttributeName": "score", "AttributeType": "N"},
                              {"AttributeName": "region", "AttributeType": "S"}],
        LocalSecondaryIndexes=[{
            "IndexName": _LSI,
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"},
                          {"AttributeName": "score", "KeyType": "RANGE"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"}}],
        GlobalSecondaryIndexes=[{
            "IndexName": _GSI,
            "KeySchema": [{"AttributeName": "region", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"}}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    deadline = time.monotonic() + _wait_s(ctx, 300.0)
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        states = [desc["TableStatus"]] + [g["IndexStatus"] for g in desc.get(
            "GlobalSecondaryIndexes", [])]
        if len(states) == 2 and set(states) == {"ACTIVE"}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"table and index states stayed {states!r}")
        time.sleep(2)

    # Stored before the run: in both indexes until the bulk record replaces it.
    ddb.put_item(TableName=table, Item={"pk": {"S": "p1"}, "sk": {"S": "c"},
                                        "score": {"N": "7"}, "region": {"S": "east"}})
    _gsi_until(ctx, ddb, table, "east", {("p1", "c")})

    records = [
        {"pk": {"S": "p1"}, "sk": {"S": "a"}, "score": {"N": "5"}, "region": {"S": "west"},
         "note": {"S": "first"}},
        {"pk": {"S": "p1"}, "sk": {"S": "b"}, "score": {"N": "2"}, "note": {"S": "no region"}},
        {"pk": {"S": "p2"}, "sk": {"S": "a"}, "score": {"N": "9"}, "region": {"S": "west"}},
        {"pk": {"S": "p1"}, "sk": {"S": "c"}, "note": {"S": "keys dropped"}},
    ]
    body = "".join(json.dumps({"Item": r}, separators=(",", ":")) + "\n" for r in records)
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
    assert summary == ("COMPLETED", 4, 0), (
        f"(status, processed, failed) was {summary!r} with failure code "
        f"{done.get('FailureCode')!r}; expected ('COMPLETED', 4, 0)"
    )

    pages = ddb.get_paginator("query").paginate(
        TableName=table, IndexName=_LSI, ConsistentRead=True,
        KeyConditionExpression="pk = :p", ExpressionAttributeValues={":p": {"S": "p1"}})
    local = [item for page in pages for item in page["Items"]]
    ordered = [(i["sk"]["S"], i["score"]["N"]) for i in local]
    assert ordered == [("b", "2"), ("a", "5")], (
        f"the local index returned (sk, score) {ordered!r} for p1; expected b then a in score "
        "order, and no entry for c, whose new image has no score"
    )
    local_attrs = sorted({tuple(sorted(i)) for i in local})
    assert local_attrs == [("pk", "score", "sk")], (
        f"a KEYS_ONLY local index projected attribute sets {local_attrs!r}"
    )

    west = _gsi_until(ctx, ddb, table, "west", {("p1", "a"), ("p2", "a")})
    west_attrs = sorted({tuple(sorted(i)) for i in west})
    assert west_attrs == [("pk", "region", "sk")], (
        f"a KEYS_ONLY global index projected attribute sets {west_attrs!r}"
    )
    _gsi_until(ctx, ddb, table, "east", set())

    replaced = ddb.get_item(TableName=table, Key={"pk": {"S": "p1"}, "sk": {"S": "c"}},
                            ConsistentRead=True).get("Item")
    assert replaced == records[3], (
        f"the overwritten item reads back as {replaced!r}, expected {records[3]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
