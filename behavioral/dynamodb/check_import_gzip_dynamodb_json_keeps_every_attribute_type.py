"""import-gzip-dynamodb-json-keeps-every-attribute-type."""

from __future__ import annotations

import base64
import gzip
import json
import time
from decimal import Decimal

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-gzip-dynamodb-json-keeps-every-attribute-type"
GROUP = "import-from-s3"
SERVICES = ["dynamodb"]

_DONE = ("COMPLETED", "FAILED", "CANCELLED")
_BLOB = b"\x00\x01binary\xff"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _source_bucket(ctx, s3) -> str:
    """A tagged bucket of the check's own, emptied and deleted at the end."""
    name = ctx.unique_name("sim2real-ddbgz-").lower()
    req = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_teardown(lambda: _empty_and_remove(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_remove(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _import_state(ddb, arn: str, budget_s: float) -> dict:
    """DescribeImport polled with backoff until the import reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        desc = ddb.describe_import(ImportArn=arn)["ImportTableDescription"]
        if desc["ImportStatus"] in _DONE:
            return desc
        if time.monotonic() + pause > deadline:
            raise AssertionError(
                f"import still {desc['ImportStatus']!r} after {budget_s:.0f}s of polling"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _finish_and_drop(ddb, arn: str, table: str) -> None:
    """Let the import end, then delete the table it created and wait until it is gone."""
    _import_state(ddb, arn, 240.0)
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A GZIP-compressed DynamoDB JSON object imports into a new table with each item's
    S, N, B, BOOL, NULL, SS, NS, L and M values intact, readable through GetItem and Scan.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataImport.HowItWorks.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = _source_bucket(ctx, s3)
    table = ctx.unique_name("sim2real-ddbgz-")
    blob_b64 = base64.b64encode(_BLOB).decode("ascii")

    lines = [
        {"Item": {
            "pk": {"S": "order-1"}, "qty": {"N": "12.50"}, "paid": {"BOOL": True},
            "note": {"NULL": True}, "raw": {"B": blob_b64},
            "labels": {"SS": ["red", "blue"]}, "sizes": {"NS": ["3", "10"]},
        }},
        {"Item": {
            "pk": {"S": "order-2"},
            "lines": {"L": [{"S": "widget"}, {"N": "-4"}, {"BOOL": False}]},
            "ship": {"M": {"street": {"S": "123 Any Street"}, "floor": {"N": "7"}}},
        }},
        {"Item": {"pk": {"S": "order-3"}, "qty": {"N": "0"}}},
    ]
    body = "\n".join(json.dumps(line) for line in lines).encode("utf-8")
    s3.put_object(Bucket=bucket, Key="orders/part-0.json.gz", Body=gzip.compress(body, mtime=0))

    started = ddb.import_table(
        S3BucketSource={"S3Bucket": bucket, "S3KeyPrefix": "orders/"},
        InputFormat="DYNAMODB_JSON",
        InputCompressionType="GZIP",
        TableCreationParameters={
            "TableName": table,
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
            "BillingMode": "PAY_PER_REQUEST",
        },
    )["ImportTableDescription"]
    arn = started["ImportArn"]
    ctx.on_cleanup(lambda a=arn, t=table: _finish_and_drop(ddb, a, t))
    assert started["ImportStatus"] in ("IN_PROGRESS", "COMPLETED"), (
        f"ImportTable started in status {started['ImportStatus']!r}"
    )

    done = _import_state(ddb, arn, max(60.0, (ctx.time_left() or 900.0) - 120.0))
    assert done["ImportStatus"] == "COMPLETED", f"import ended as {done['ImportStatus']!r}: {done!r}"
    summary = (done["InputFormat"], done["InputCompressionType"], done["ProcessedItemCount"],
               done["ImportedItemCount"], done.get("ErrorCount", 0))
    assert summary == ("DYNAMODB_JSON", "GZIP", 3, 3, 0), (
        f"(format, compression, processed, imported, errors) was {summary!r}, "
        "expected ('DYNAMODB_JSON', 'GZIP', 3, 3, 0)"
    )

    one = ddb.get_item(TableName=table, Key={"pk": {"S": "order-1"}}, ConsistentRead=True)["Item"]
    assert Decimal(one["qty"]["N"]) == Decimal("12.5"), f"qty read back as {one['qty']!r}"
    assert one["paid"] == {"BOOL": True}, f"paid read back as {one['paid']!r}"
    assert one["note"] == {"NULL": True}, f"note read back as {one['note']!r}"
    assert one["raw"] == {"B": _BLOB}, f"the binary value read back as {one['raw']!r}"
    assert sorted(one["labels"]["SS"]) == ["blue", "red"], f"labels read back as {one['labels']!r}"
    sizes = sorted(Decimal(n) for n in one["sizes"]["NS"])
    assert sizes == [Decimal(3), Decimal(10)], f"sizes read back as {one['sizes']!r}"

    two = ddb.get_item(TableName=table, Key={"pk": {"S": "order-2"}}, ConsistentRead=True)["Item"]
    seq = two["lines"]["L"]
    assert [list(v)[0] for v in seq] == ["S", "N", "BOOL"], f"the list read back as {seq!r}"
    assert (seq[0]["S"], Decimal(seq[1]["N"]), seq[2]["BOOL"]) == ("widget", Decimal(-4), False), (
        f"the list values read back as {seq!r}"
    )
    ship = two["ship"]["M"]
    assert (ship["street"], Decimal(ship["floor"]["N"])) == ({"S": "123 Any Street"}, Decimal(7)), (
        f"the map read back as {two['ship']!r}"
    )

    three = ddb.get_item(TableName=table, Key={"pk": {"S": "order-3"}}, ConsistentRead=True)["Item"]
    assert set(three) == {"pk", "qty"}, f"order-3 read back with attributes {sorted(three)!r}"
    assert Decimal(three["qty"]["N"]) == 0, f"order-3 qty read back as {three['qty']!r}"

    scanned = {}
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        scanned.update({i["pk"]["S"]: i for i in page["Items"]})
    assert set(scanned) == {"order-1", "order-2", "order-3"}, (
        f"a scan of the table found keys {sorted(scanned)!r}"
    )
    for got in (one, two, three):
        key = got["pk"]["S"]
        assert scanned[key] == got, f"Scan served {key} as {scanned[key]!r}, GetItem as {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
