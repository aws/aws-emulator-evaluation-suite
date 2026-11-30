"""ddb-csv-row-with-empty-key-value-rejected-validationexception."""

from __future__ import annotations

import csv
import io
import time

from behavioral_harness import tags

CHECK = "ddb-csv-row-with-empty-key-value-rejected-validationexception"
GROUP = "derived-schema"
SERVICES = ["dynamodb", "s3"]

# Row 2 has a blank merchant_id. String is nullable in the model, but an empty String key
# attribute is rejected.
_SEED = {
    "deals.csv": (
        "deal_id,merchant_id,status\n"
        "D001,M01,ACTIVE\n"
        "D002,,ACTIVE\n"
        "D003,M02,ARCHIVED\n"
    )
}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutItem of a CSV row with a blank range-key value fails ValidationException and leaves the
    item count unchanged; the well-formed rows load and repairing only the blank cell is accepted.
    """
    s3 = ctx.client("s3")
    ddb = ctx.client("dynamodb")

    bucket = ctx.unique_name("sim2real-scn-csvbad-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    for key, body in _SEED.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode())

    # The rows are parsed from the object S3 serves back, not the local seed.
    raw = s3.get_object(Bucket=bucket, Key="deals.csv")["Body"].read().decode()
    rows = list(csv.DictReader(io.StringIO(raw)))
    assert len(rows) == 3, f"the object read back from S3 must parse to 3 rows, got {rows!r}"
    blank = [r for r in rows if r["merchant_id"] == ""]
    assert len(blank) == 1, f"exactly one seeded row must have a blank key column, got {blank!r}"

    # --- full setup: the table, and the two well-formed rows loaded.
    table = ctx.unique_name("sim2real-scn-baddeals-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "deal_id", "AttributeType": "S"},
            {"AttributeName": "merchant_id", "AttributeType": "S"},
        ],
        KeySchema=[
            {"AttributeName": "deal_id", "KeyType": "HASH"},
            {"AttributeName": "merchant_id", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: _delete_table(ctx, table))
    _poll_until(
        lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"],
        lambda s: s == "ACTIVE",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"table {table} reaches ACTIVE",
    )
    for row in rows:
        if row["merchant_id"]:
            ddb.put_item(TableName=table, Item={k: {"S": v} for k, v in row.items()})
    before = _poll_until(
        lambda: _scan_count(ddb, table),
        lambda c: c == 2,
        timeout_s=90.0,
        interval_s=2.0,
        description=f"{table} holds the 2 well-formed rows",
    )
    assert before == 2, f"the good rows did not load: {table} holds {before!r} items"

    # --- break exactly one thing: the blank range-key cell, everything else identical.
    bad = blank[0]
    empty_key = ("One or more parameter values are not valid. The AttributeValue for a key "
                 "attribute cannot contain an empty string value. Key: merchant_id")
    code, message = _error(
        lambda: ddb.put_item(TableName=table, Item={k: {"S": v} for k, v in bad.items()})
    )
    assert code == "ValidationException", (
        f"a row with an empty range-key value must be rejected ValidationException, got {code!r} -- "
        f"the row was {bad!r}"
    )
    assert message == empty_key, f"expected message {empty_key!r}, got {message!r}"

    # --- the effect is absent: the count did not move, and the row's key is not in the table.
    after = _scan_count(ddb, table)
    assert after == before, (
        f"the rejected row still landed: {table} went from {before} to {after} items"
    )
    stored = _scan_deal_ids(ddb, table)
    assert stored == ["D001", "D003"], (
        f"the table should hold only the two well-formed deal_ids, holds {stored!r} -- "
        f"{bad['deal_id']!r} must not be present under any range key"
    )
    # The empty key is unaddressable, not merely unwritable: GetItem rejects it with the same code
    # rather than returning an empty result.
    read_code, read_message = _error(
        lambda: ddb.get_item(
            TableName=table,
            Key={"deal_id": {"S": bad["deal_id"]}, "merchant_id": {"S": ""}},
            ConsistentRead=True,
        )
    )
    assert read_code == "ValidationException", (
        f"GetItem on an empty range key must be rejected ValidationException, got {read_code!r}"
    )
    assert read_message == empty_key, f"expected message {empty_key!r}, got {read_message!r}"

    # --- the positive control: repair only the blank cell and the same row is accepted.
    repaired = dict(bad, merchant_id="M99")
    ddb.put_item(TableName=table, Item={k: {"S": v} for k, v in repaired.items()})
    got = ddb.get_item(
        TableName=table,
        Key={"deal_id": {"S": repaired["deal_id"]}, "merchant_id": {"S": "M99"}},
        ConsistentRead=True,
    )
    assert got.get("Item", {}).get("status") == {"S": bad["status"]}, (
        f"the repaired row should load unchanged apart from the key cell, got {got.get('Item')!r} "
        f"-- so only the empty key was ever the problem"
    )
    final = _poll_until(
        lambda: _scan_count(ddb, table),
        lambda c: c == 3,
        timeout_s=90.0,
        interval_s=2.0,
        description=f"{table} holds 3 items after the repair",
    )
    assert final == 3, f"{table} holds {final} items after the control write, expected 3"


def _error(fn) -> tuple[str, str]:
    """Return the (code, message) fn() raises; raise if the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _scan_count(ddb, table: str) -> int:
    """The table's TOTAL item count, paginated -- ``Count`` is that PAGE's count, not the table's."""
    total = 0
    kwargs = {"TableName": table, "Select": "COUNT"}
    while True:
        resp = ddb.scan(**kwargs)
        total += resp["Count"]
        if "LastEvaluatedKey" not in resp:
            return total
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def _scan_deal_ids(ddb, table: str) -> list[str]:
    """Every stored deal_id, paginated."""
    ids: list[str] = []
    kwargs: dict = {"TableName": table, "ProjectionExpression": "deal_id"}
    while True:
        resp = ddb.scan(**kwargs)
        ids.extend(i["deal_id"]["S"] for i in resp.get("Items") or [])
        if "LastEvaluatedKey" not in resp:
            return sorted(ids)
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def _delete_table(ctx, table: str) -> None:
    """Teardown: a delete that fails raises, so the leak is reported."""
    ctx.client("dynamodb").delete_table(TableName=table)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; a failure raises."""
    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
        ]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
