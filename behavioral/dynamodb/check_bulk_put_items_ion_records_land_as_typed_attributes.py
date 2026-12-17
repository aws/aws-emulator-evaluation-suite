"""bulk-put-items-ion-records-land-as-typed-attributes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-ion-records-land-as-typed-attributes"
GROUP = "bulk-put-items"
SERVICES = ["dynamodb"]

_IN = "ion-in/"
_OUT = "ion-out/"
# One Ion struct per line, each preceded by its version marker.
_ION_LINES = [
    '$ion_1_0 {Item:{pk:"crate-1",label:"oak",weight:12.5,sealed:true,'
    'stamp:{{c2VhbGVk}},labels:$dynamodb_SS::["fragile","dry"],'
    'sizes:$dynamodb_NS::[1.5,2.25],parts:["lid",3.5],dims:{depth:"deep",stacked:false}}}',
    '$ion_1_0 {Item:{pk:"crate-2",label:"pine",weight:4.75}}',
]
_EXPECTED = {
    "crate-1": {
        "pk": {"S": "crate-1"},
        "label": {"S": "oak"},
        "weight": {"N": "12.5"},
        "sealed": {"BOOL": True},
        "stamp": {"B": b"sealed"},
        "labels": {"SS": ["dry", "fragile"]},
        "sizes": {"NS": ["1.5", "2.25"]},
        "parts": {"L": [{"S": "lid"}, {"N": "3.5"}]},
        "dims": {"M": {"depth": {"S": "deep"}, "stacked": {"BOOL": False}}},
    },
    "crate-2": {"pk": {"S": "crate-2"}, "label": {"S": "pine"}, "weight": {"N": "4.75"}},
}
_TERMINAL = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}


def _time_for(ctx, cap_s: float) -> float:
    """``cap_s`` bounded by what is left of the check's budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(15.0, min(cap_s, left - 20.0))


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an accepted call raises with its answer."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _table_gone(ddb, table: str) -> None:
    """Delete ``table`` (a run just ending can hold it a moment) and wait until it is absent."""
    pause = 1.0
    for attempt in range(8):
        try:
            ddb.delete_table(TableName=table)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _end_run(ddb, arn: str) -> None:
    """Cancel the run if it has not ended and wait for its terminal status."""
    status = ddb.describe_bulk_operation(BulkOperationArn=arn)[
        "BulkOperationDescription"]["BulkOperationStatus"]
    if status not in _TERMINAL and status != "CANCELLING":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    deadline = time.monotonic() + 90.0
    while status not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"the run stayed {status!r} through cleanup")
        time.sleep(2)
        status = ddb.describe_bulk_operation(BulkOperationArn=arn)[
            "BulkOperationDescription"]["BulkOperationStatus"]


def _poll_terminal(ddb, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the run was {desc['BulkOperationStatus']!r} at {budget_s:.0f}s")
        time.sleep(2)


def _normalised(item: dict) -> dict:
    """``item`` with its set members sorted, since a set carries no order."""
    out = {}
    for name, value in item.items():
        kind, inner = next(iter(value.items()))
        out[name] = {kind: sorted(inner)} if kind in ("SS", "NS", "BS") else value
    return out


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """Bulk put reads Ion input and maps each Ion type to its DynamoDB type (decimal to N, blob to
    B, annotated lists to sets, struct to M); InputFormat CSV is refused against the enum set.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    table = ctx.unique_name("sim2real-bpion-")
    bucket = ctx.unique_name("sim2real-bpion-").lower()

    region_cfg = {}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        region_cfg["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **region_cfg)
    ctx.on_cleanup(lambda: _empty_bucket_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=f"{_IN}crates.ion",
                  Body=("\n".join(_ION_LINES) + "\n").encode())

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _table_gone(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    def start(fmt: str) -> dict:
        return ddb.start_bulk_put_items(
            TableName=table,
            InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _IN, "InputFormat": fmt},
            OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _OUT,
                                   "OutputType": ["ERROR"]},
        )

    got = _refused(lambda: start("CSV"))
    assert got == ("ValidationException", (
        "1 validation error detected: Value 'CSV' at 'inputS3Configuration.inputFormat' failed "
        "to satisfy constraint: Member must satisfy enum value set: [ION, DYNAMODB_JSON]"
    )), (
        f"InputFormat CSV was answered with {got!r}"
    )

    arn = start("ION")["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _end_run(ddb, op))

    done = _poll_terminal(ddb, arn, _time_for(ctx, 600.0))
    assert done["BulkOperationStatus"] == "COMPLETED", (
        f"the Ion run ended {done['BulkOperationStatus']!r}, failure {done.get('FailureCode')!r}, "
        f"failed items {done.get('FailedItemCount')!r}"
    )
    assert done["InputS3Configuration"]["InputFormat"] == "ION", (
        f"the run reads back input format {done['InputS3Configuration']['InputFormat']!r}"
    )
    assert (done["ProcessedItemCount"], done["FailedItemCount"]) == (2, 0), (
        f"processed/failed were {(done['ProcessedItemCount'], done['FailedItemCount'])!r}"
    )

    for key, want in _EXPECTED.items():
        item = ddb.get_item(TableName=table, Key={"pk": {"S": key}},
                            ConsistentRead=True).get("Item")
        assert item is not None, f"item {key!r} is missing after the Ion run completed"
        assert _normalised(item) == want, f"item {key!r} landed as {item!r}"

    count = ddb.scan(TableName=table, ConsistentRead=True, Select="COUNT")["Count"]
    assert count == len(_EXPECTED), (
        f"the table holds {count} items; the refused CSV start must have written none"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
