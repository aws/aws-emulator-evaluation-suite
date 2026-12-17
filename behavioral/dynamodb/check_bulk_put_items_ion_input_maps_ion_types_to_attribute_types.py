"""bulk-put-items-ion-input-maps-ion-types-to-attribute-types."""
from __future__ import annotations

import gzip
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-ion-input-maps-ion-types-to-attribute-types"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_LOAD_WAIT_S = 900.0
_SOURCE = "ion-src/"
_SINK = "ion-out/"
_DONE = ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED")

# One Ion text record per line, each opening with the Ion version marker.
_ION_LINES = [
    '$ion_1_0 {Item:{pk:"typed", price:99.95, live:true, raw:{{AAFpb27+}}, '
    'labels:$dynamodb_SS::["x","y"], weights:$dynamodb_NS::[1.5,2.25], '
    'keys:$dynamodb_BS::[{{azE=}},{{azI=}}], '
    'trail:["step", 4.5, false], spec:{color:"teal", size:{depth:"deep"}}}}',
    '$ion_1_0 {Item:{pk:"guarded", price:10.5}, ConditionExpression:"attribute_not_exists(pk)"}',
    '$ion_1_0 {Item:{pk:"fresh", price:7.25}, ConditionExpression:"attribute_not_exists(pk)"}',
]

# Stored before the load, so the insert-only record on its key finds its condition unmet.
_PRESTORED = {"pk": {"S": "guarded"}, "price": {"N": "1"}, "origin": {"S": "direct"}}

# The table's items as the client reads them back after the load.
_EXPECTED = {
    "typed": {
        "pk": {"S": "typed"},
        "price": {"N": "99.95"},
        "live": {"BOOL": True},
        "raw": {"B": b"\x00\x01ion\xfe"},
        "labels": {"SS": ["x", "y"]},
        "weights": {"NS": ["1.5", "2.25"]},
        "keys": {"BS": [b"k1", b"k2"]},
        "trail": {"L": [{"S": "step"}, {"N": "4.5"}, {"BOOL": False}]},
        "spec": {"M": {"color": {"S": "teal"}, "size": {"M": {"depth": {"S": "deep"}}}}},
    },
    "guarded": _PRESTORED,
    "fresh": {"pk": {"S": "fresh"}, "price": {"N": "7.25"}},
}


def _cap(ctx, cap_s: float) -> float:
    """The smaller of ``cap_s`` and the runner's remaining time for the check, at least 10 s."""
    remaining = ctx.time_left()
    return cap_s if remaining is None else max(10.0, min(cap_s, remaining - 10.0))


def _unordered_sets(item: dict) -> dict:
    """``item`` with each set's members sorted: set order carries no meaning."""
    return {
        name: ({kind: sorted(value)} if kind in ("SS", "NS", "BS") else {kind: value})
        for name, attr in item.items()
        for kind, value in attr.items()
    }


def _remove_bucket(s3, bucket: str) -> None:
    """Delete the bucket's objects and the bucket, retrying while a report object arrives late."""
    for attempt in range(6):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _remove_table(ddb, table: str) -> None:
    """Delete the table, backing off while a finishing bulk operation still holds it."""
    for attempt in range(8):
        try:
            ddb.delete_table(TableName=table)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 16))


def _gzip_rows(s3, bucket: str, keys: list[str]) -> list[dict]:
    """The JSON lines of the named report objects, each stored gzip-compressed."""
    rows = []
    for key in keys:
        text = gzip.decompress(s3.get_object(Bucket=bucket, Key=key)["Body"].read()).decode()
        rows.extend(json.loads(line) for line in text.splitlines() if line.strip())
    return rows


def _describe(ddb, arn: str) -> dict:
    return ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]


def _cancel_if_running(ddb, arn: str) -> None:
    """Cancel the operation if it still runs, then wait until it has settled."""
    if _describe(ddb, arn)["BulkOperationStatus"] == "IN_PROGRESS":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    for _ in range(40):
        status = _describe(ddb, arn)["BulkOperationStatus"]
        if status in _DONE:
            return
        time.sleep(2)
    raise AssertionError(f"bulk operation still {status!r} after cancelling it")


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bulk put of Ion records maps Ion strings, decimals, bools, blobs, lists, structs and
    set-annotated lists to the matching DynamoDB types, and applies each record's own condition:
    an insert-only record on a stored key is skipped and reported, one on a free key is written.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bulkion-")
    table = ctx.unique_name("sim2real-bulkion-")

    config = {}
    if ctx.region != "us-east-1":
        config["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **config)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key=f"{_SOURCE}records.ion",
                  Body="".join(line + "\n" for line in _ION_LINES).encode())

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120})
    ddb.put_item(TableName=table, Item=_PRESTORED)

    arn = ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()),
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _SOURCE, "InputFormat": "ION"},
        OutputS3Configuration={
            "S3Bucket": bucket, "S3KeyPrefix": _SINK,
            "OutputType": ["ERROR", "CONDITION_CHECK_FAILURE"],
        },
    )["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _cancel_if_running(ddb, op))

    deadline = time.monotonic() + _cap(ctx, _LOAD_WAIT_S)
    while (desc := _describe(ddb, arn))["BulkOperationStatus"] not in _DONE:
        assert time.monotonic() < deadline, f"bulk operation still {desc['BulkOperationStatus']!r}"
        time.sleep(2)
    result = (desc["BulkOperationStatus"], desc.get("ProcessedItemCount"), desc.get("FailedItemCount"))
    assert result == ("COMPLETED", len(_ION_LINES), 0), (
        f"status, processed and failed counts {result!r} "
        f"({desc.get('FailureCode')!r}: {desc.get('FailureMessage')!r})"
    )

    for key, want in _EXPECTED.items():
        got = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")
        assert got is not None, f"the Ion record {key!r} was never written"
        assert _unordered_sets(got) == _unordered_sets(want), f"the Ion record {key!r} reads {got!r}"
    stored = sorted(i["pk"]["S"] for i in ddb.scan(TableName=table, ConsistentRead=True)["Items"])
    assert stored == sorted(_EXPECTED), f"the table holds keys {stored!r}"

    written = [
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_SINK)
        for o in page.get("Contents", [])
    ]
    errors = [k for k in written if "/errors/" in k]
    assert errors == [], f"a run with every record well formed wrote error reports {errors!r}"
    unmet = _gzip_rows(s3, bucket, [k for k in written if "/condition-check-failures/" in k])
    assert len(unmet) == 1, f"the condition-check report holds {len(unmet)} rows: {unmet!r}"
    source = f"arn:{arn.split(':')[1]}:s3:::{bucket}/{_SOURCE}records.ion"
    assert unmet[0]["itemLocation"] == {"inputSourceArn": source, "itemIndex": 1}, (
        f"the skipped Ion record is located at {unmet[0]['itemLocation']!r}"
    )
    assert unmet[0].get("oldImage") == {"Item": _PRESTORED}, (
        f"the skipped Ion record's stored image reads {unmet[0].get('oldImage')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
