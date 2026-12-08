"""bulk-put-items-completed-run-lists-with-its-counts-and-items."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-completed-run-lists-with-its-counts-and-items"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_COMPLETE_WAIT_S = 1500.0
_LISTING_WAIT_S = 120.0
_SOURCE_PREFIX = "source/"
_RESULT_PREFIX = "result/"
_TERMINAL = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_OP_ID = re.compile(r"[A-Za-z0-9-]+")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# Two input objects, each one DynamoDB JSON record per line.
_RECORDS = {
    "source/part-a.json": [
        {"pk": {"S": "alpha"}, "qty": {"N": "3"}, "label": {"S": "first"}},
        {"pk": {"S": "bravo"}, "qty": {"N": "-12.5"}, "flags": {"SS": ["x", "y"]}},
    ],
    "source/part-b.json": [
        {"pk": {"S": "charlie"}, "nested": {"M": {"depth": {"N": "1"}, "on": {"BOOL": True}}},
         "seq": {"L": [{"S": "a"}, {"N": "2"}]}},
    ],
}


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's bound: ``cap_s`` within the runner's remaining time, with a 10 s floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _empty_and_delete_bucket(s3, bucket: str, budget_s: float = 90.0) -> None:
    """Delete every object in ``bucket``, then the bucket, re-listing if a late write lands."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=bucket, Key=obj["Key"])
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or time.monotonic() > deadline:
                raise
            time.sleep(2)


def _delete_table_when_free(ddb, table: str, budget_s: float = 90.0) -> None:
    """Delete ``table``; a bulk operation still winding down holds it with ResourceInUse."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        try:
            ddb.delete_table(TableName=table)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)


def _settle_operation(ddb, arn: str, budget_s: float = 60.0) -> None:
    """Cancel ``arn`` unless it already ended, then wait for a terminal status."""
    status = ddb.describe_bulk_operation(BulkOperationArn=arn)[
        "BulkOperationDescription"]["BulkOperationStatus"]
    if status in _TERMINAL:
        return
    if status != "CANCELLING":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        status = ddb.describe_bulk_operation(BulkOperationArn=arn)[
            "BulkOperationDescription"]["BulkOperationStatus"]
        if status in _TERMINAL:
            return
        time.sleep(2)
    raise AssertionError(f"bulk operation still {status!r} after {budget_s}s of cleanup")


def _await_terminal(ddb, arn: str, budget_s: float) -> dict:
    """Poll DescribeBulkOperation until the operation reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"bulk operation still {desc['BulkOperationStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(2)


def _summary_for(ddb, arn: str) -> list:
    """Every summary the listing holds for ``arn``, across all pages."""
    hits = []
    for page in ddb.get_paginator("list_bulk_operations").paginate():
        hits.extend(s for s in page["BulkOperationsSummaryList"] if s["BulkOperationArn"] == arn)
    return hits


def _await_listed_terminal(ddb, arn: str, budget_s: float) -> list:
    """Poll the listing until it holds ``arn`` with a terminal status."""
    deadline = time.monotonic() + budget_s
    while True:
        hits = _summary_for(ddb, arn)
        if hits and all(h["BulkOperationStatus"] in _TERMINAL for h in hits):
            return hits
        if time.monotonic() > deadline:
            raise AssertionError(f"listing entries for the operation after {budget_s:.0f}s: {hits!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """A bulk put of staged S3 records completes, writes each record as an item, reports its own
    counts and byte totals, and ListBulkOperations lists it with the same status and times; its
    completion manifest marks each input object fully processed.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ListBulkOperations.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bulkload-")
    table = ctx.unique_name("sim2real-bulkload-")
    token = str(uuid.uuid4())

    where = {}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))

    staged_bytes = 0
    for key, items in _RECORDS.items():
        body = "".join(json.dumps({"Item": item}) + "\n" for item in items).encode()
        s3.put_object(Bucket=bucket, Key=key, Body=body)
        staged_bytes += len(body)
    expected = {item["pk"]["S"]: item for items in _RECORDS.values() for item in items}

    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(lambda: _delete_table_when_free(ddb, table))
    table_arn = created["TableArn"]
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    table_id = ddb.describe_table(TableName=table)["Table"]["TableId"]
    assert _UUID.fullmatch(table_id), f"the table id is not a UUID ({len(table_id)} characters)"

    started = ddb.start_bulk_put_items(
        ClientToken=token,
        TableName=table,
        InputS3Configuration={
            "S3Bucket": bucket,
            "S3KeyPrefix": _SOURCE_PREFIX,
            "InputFormat": "DYNAMODB_JSON",
            "InputCompressionType": "NONE",
        },
        OutputS3Configuration={
            "S3Bucket": bucket,
            "S3KeyPrefix": _RESULT_PREFIX,
            "OutputType": ["ERROR"],
        },
        PerformanceTier="STANDARD",
    )["BulkOperationDescription"]
    arn = started["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _settle_operation(ddb, op))

    arn_tail = f":dynamodb:{ctx.region}:{ctx.account}:bulk-operation/"
    head, _, op_id = arn.partition(arn_tail)
    assert re.fullmatch(r"arn:aws[a-z-]*", head) and _OP_ID.fullmatch(op_id), (
        f"the start returned a handle that is not a bulk-operation ARN of this account: "
        f"{len(arn)} characters, partition {head!r}"
    )
    assert started["BulkOperationStatus"] in ("IN_PROGRESS", "COMPLETED"), (
        f"a fresh start reported status {started['BulkOperationStatus']!r}"
    )
    assert started["ClientToken"] == token, "the start did not echo the client token it was given"

    done = _await_terminal(ddb, arn, _budget_s(ctx, _COMPLETE_WAIT_S))
    assert done["BulkOperationStatus"] == "COMPLETED", (
        f"the operation ended {done['BulkOperationStatus']!r} with "
        f"{done.get('FailureCode')!r}: {done.get('FailureMessage')!r}"
    )
    assert done["ProcessedItemCount"] == len(expected), (
        f"processed {done['ProcessedItemCount']!r} records, staged {len(expected)}"
    )
    assert done["FailedItemCount"] == 0, f"failed item count {done['FailedItemCount']!r}"
    assert done["TotalInputBytes"] == staged_bytes, (
        f"total input bytes {done['TotalInputBytes']!r}, staged {staged_bytes}"
    )
    assert done["ProcessedInputBytes"] == staged_bytes, (
        f"processed input bytes {done['ProcessedInputBytes']!r}, staged {staged_bytes}"
    )
    details = [(d["TableName"], d["TableId"]) for d in done["TableDetails"]]
    assert details == [(table, table_id)], (
        f"the operation names {len(details)} target(s); name as given "
        f"{[n == table for n, _ in details]!r}, name as ARN {[n == table_arn for n, _ in details]!r}, "
        f"table id matches {[i == table_id for _, i in details]!r}"
    )
    assert done["InputS3Configuration"]["S3KeyPrefix"] == _SOURCE_PREFIX, (
        f"the input prefix reads back as {done['InputS3Configuration']['S3KeyPrefix']!r}"
    )
    assert done["OutputS3Configuration"]["OutputType"] == ["ERROR"], (
        f"the report types read back as {done['OutputS3Configuration']['OutputType']!r}"
    )
    assert done["PerformanceTier"] == "STANDARD", f"tier {done['PerformanceTier']!r}"
    assert done["StartTime"] <= done["EndTime"], (
        f"end {done['EndTime']!r} precedes start {done['StartTime']!r}"
    )

    listed = _await_listed_terminal(ddb, arn, _budget_s(ctx, _LISTING_WAIT_S))
    assert len(listed) == 1, f"the listing holds {len(listed)} entries for the one operation"
    summary = listed[0]
    assert summary["BulkOperationStatus"] == "COMPLETED", (
        f"the listing reports status {summary['BulkOperationStatus']!r}"
    )
    assert summary["StartTime"] == done["StartTime"], (
        f"listed start {summary['StartTime']!r} differs from described {done['StartTime']!r}"
    )
    assert summary.get("EndTime") == done["EndTime"], (
        f"listed end {summary.get('EndTime')!r} differs from described {done['EndTime']!r}"
    )

    for pk, item in expected.items():
        got = ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")
        assert got == item, f"item {pk!r} reads back as {got!r}, staged {item!r}"
    count = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == len(expected), f"the table holds {count} items, staged {len(expected)}"

    reports = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=_RESULT_PREFIX) for o in page.get("Contents", [])]
    manifests = [k for k in reports if k.endswith("/manifest-files.json")]
    assert manifests == reports and len(manifests) == 1, (
        f"{len(manifests)} completion manifests among {len(reports)} report objects of an error-free run"
    )
    body = s3.get_object(Bucket=bucket, Key=manifests[0])["Body"].read().decode()
    rows = sorted(
        (e["inputSourceArn"], e["fileProcessingStatus"], e["processedRanges"])
        for e in (json.loads(line) for line in body.splitlines() if line.strip())
    )
    partition = head.split(":")[1]
    want = sorted(
        (f"arn:{partition}:s3:::{bucket}/{key}", "FULLY_PROCESSED", [[0, len(items) - 1]])
        for key, items in _RECORDS.items()
    )
    assert rows == want, f"the completion manifest records {rows!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
