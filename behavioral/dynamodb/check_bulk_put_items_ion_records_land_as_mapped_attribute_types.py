"""bulk-put-items-ion-records-land-as-mapped-attribute-types."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-ion-records-land-as-mapped-attribute-types"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_RUN_WAIT_S = 600.0
_FINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED")
_SOURCE_KEY = "ion-in/records.ion"

# One Ion struct per line, each behind its own version marker; values cover every mapped type.
_ION_LINES = [
    '$ion_1_0 {Item:{pk:"crate-7", label:"oak crate", weight:12.50, fragile:true, '
    'stamp:{{c3RhbXA=}}, colours:$dynamodb_SS::["umber","teal"], '
    'sizes:$dynamodb_NS::[3.0, 1.5], parts:["lid", 2.0], dims:{deep:4.25, tags:["x"]}}}',
    '$ion_1_0 {Item:{pk:"crate-8", label:"pine crate", weight:0.75, fragile:false}}',
]
_EXPECTED = {
    "crate-7": {
        "pk": {"S": "crate-7"},
        "label": {"S": "oak crate"},
        "weight": {"N": "12.5"},
        "fragile": {"BOOL": True},
        "stamp": {"B": b"stamp"},
        "colours": {"SS": ["teal", "umber"]},
        "sizes": {"NS": ["1.5", "3"]},
        "parts": {"L": [{"S": "lid"}, {"N": "2"}]},
        "dims": {"M": {"deep": {"N": "4.25"}, "tags": {"L": [{"S": "x"}]}}},
    },
    "crate-8": {
        "pk": {"S": "crate-8"},
        "label": {"S": "pine crate"},
        "weight": {"N": "0.75"},
        "fragile": {"BOOL": False},
    },
}


def _within(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 15.0))


def _empty_and_drop(s3, bucket: str) -> None:
    """Remove every object in ``bucket``, then the bucket; a vanished bucket is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _settle(ddb, arn: str, budget_s: float) -> dict:
    """Poll the operation until it reports a final status, raising when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _FINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"bulk operation still {desc['BulkOperationStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(2)


def _cancel(ddb, arn: str, final, *gone: str) -> None:
    """Cancel the operation; a ValidationException passes only once the run shows a final status."""
    try:
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in gone:
            return
        if code != "ValidationException":
            raise
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] not in final:
            raise


def _stop(ddb, arn: str, budget_s: float = 120.0) -> None:
    """Cancel the operation unless it already ended, and wait for its final status."""
    desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if desc["BulkOperationStatus"] not in _FINAL:
        _cancel(ddb, arn, _FINAL)
    _settle(ddb, arn, budget_s)


def _canonical(item: dict | None) -> dict | None:
    """``item`` with set members sorted, since a set's order is not part of its value."""
    if item is None:
        return None
    out = {}
    for name, value in item.items():
        kind, inner = next(iter(value.items()))
        out[name] = {kind: sorted(inner)} if kind in ("SS", "NS", "BS") else value
    return out


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Ion-format bulk records are written with each Ion type mapped to its DynamoDB type: string to S,
    decimal to N, bool to BOOL, blob to B, annotated lists to SS and NS, lists to L, structs to M.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    table = ctx.unique_name("sim2real-bpion-")
    bucket = ctx.unique_name("sim2real-bpion-")

    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _empty_and_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body="\n".join(_ION_LINES).encode() + b"\n")

    started = ddb.start_bulk_put_items(
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _SOURCE_KEY, "InputFormat": "ION"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "ion-out", "OutputType": ["ERROR"]},
    )
    arn = started["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _stop(ddb, op))

    done = _settle(ddb, arn, _within(ctx, _RUN_WAIT_S))
    summary = (done["BulkOperationStatus"], done.get("ProcessedItemCount"), done.get("FailedItemCount"))
    assert summary == ("COMPLETED", 2, 0), (
        f"status, processed and failed counts were {summary!r}, expected ('COMPLETED', 2, 0); "
        f"failure code {done.get('FailureCode')!r}"
    )
    assert done["InputS3Configuration"]["InputFormat"] == "ION", (
        f"the operation reports input format {done['InputS3Configuration'].get('InputFormat')!r}"
    )

    for key, want in _EXPECTED.items():
        got = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")
        assert _canonical(got) == want, f"the Ion record {key!r} reads back as {got!r}, expected {want!r}"

    keys = sorted(
        item["pk"]["S"]
        for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True)
        for item in page["Items"]
    )
    assert keys == sorted(_EXPECTED), f"the table holds keys {keys!r}, staged {sorted(_EXPECTED)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
