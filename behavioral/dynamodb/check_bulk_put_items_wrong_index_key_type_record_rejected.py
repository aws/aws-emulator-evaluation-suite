"""bulk-put-items-wrong-index-key-type-record-rejected."""
from __future__ import annotations

import gzip
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-wrong-index-key-type-record-rejected"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_SOURCE_KEY = "feed/part-0.jsonl"
_REPORT_PREFIX = "report/"
_ENDED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED")
_RUN_CAP_S = 1500.0
_INDEX = "by-grp"

_LISTED = {"id": {"S": "listed"}, "grp": {"S": "west"}}
_MISTYPED = {"id": {"S": "mistyped"}, "grp": {"N": "7"}}
_UNINDEXED = {"id": {"S": "unindexed"}, "note": {"S": "carries no index key"}}
_RECORDS = [{"Item": _LISTED}, {"Item": _MISTYPED}, {"Item": _UNINDEXED}]
# The index key is declared as a string; the refused record carries it as a number.
_MISMATCH = ("One or more parameter values were invalid: Type mismatch for Index Key grp "
             f"Expected: S Actual: N IndexName: {_INDEX}")


def _wait_cap(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to what the runner has left minus a margin."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(10.0, min(cap_s, left - 15.0))


def _drop_bucket(s3, bucket: str, budget_s: float = 90.0) -> None:
    """Empty and delete ``bucket``; a report object written late sends it round again."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        try:
            for page in listed:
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


def _drop_table(ddb, table: str, attempts: int = 8) -> None:
    """Delete ``table``, backing off while a finishing bulk operation still holds it."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            ddb.delete_table(TableName=table)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == attempts - 1:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)


def _stop_operation(ddb, arn: str, budget_s: float = 90.0) -> None:
    """Cancel ``arn`` if it is still running, then wait until it has ended."""
    deadline = time.monotonic() + budget_s
    cancelled = False
    while True:
        status = ddb.describe_bulk_operation(BulkOperationArn=arn)[
            "BulkOperationDescription"]["BulkOperationStatus"]
        if status in _ENDED:
            return
        if not cancelled and status != "CANCELLING":
            ddb.cancel_bulk_operation(BulkOperationArn=arn)
            cancelled = True
        if time.monotonic() > deadline:
            raise AssertionError(f"the bulk operation was still {status!r} when cleanup gave up")
        time.sleep(2)


def _await_end(ddb, arn: str, budget_s: float) -> dict:
    """The operation's description once it reports one of the ended statuses."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _ENDED:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the bulk operation had not ended after {budget_s:.0f}s: "
                f"{desc['BulkOperationStatus']!r}"
            )
        time.sleep(2)


def _jsonl(raw: bytes) -> list:
    """Rows of a JSON Lines report object, gunzipped when it is compressed."""
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return [json.loads(line) for line in raw.decode().splitlines() if line.strip()]


def _index_ids(ddb, table: str, budget_s: float, want: list) -> list:
    """Item ids a scan of the index returns, read until they equal ``want`` or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = sorted(i["id"]["S"] for page in ddb.get_paginator("scan").paginate(
            TableName=table, IndexName=_INDEX) for i in page["Items"])
        if ids == want or time.monotonic() > deadline:
            return ids
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bulk put record whose global secondary index key has the wrong type is refused alone and
    counted as failed; it reaches neither the table nor the index, while a record with no index
    key is written to the table only and a well-typed one appears in both.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Output.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpgsi-")
    table = ctx.unique_name("sim2real-bpgsi-")

    placement = {}
    # CreateBucket in us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    body = "\n".join(json.dumps(r, separators=(",", ":")) for r in _RECORDS) + "\n"
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=body.encode())

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "grp", "AttributeType": "S"}],
        GlobalSecondaryIndexes=[{"IndexName": _INDEX,
                                 "KeySchema": [{"AttributeName": "grp", "KeyType": "HASH"}],
                                 "Projection": {"ProjectionType": "KEYS_ONLY"}}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    started = ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()),
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _SOURCE_KEY,
                              "InputFormat": "DYNAMODB_JSON", "InputCompressionType": "NONE"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _REPORT_PREFIX,
                               "OutputType": ["ERROR"]},
    )["BulkOperationDescription"]
    op_arn = started["BulkOperationArn"]
    ctx.on_cleanup(lambda arn=op_arn: _stop_operation(ddb, arn))

    final = _await_end(ddb, op_arn, _wait_cap(ctx, _RUN_CAP_S))
    outcome = (final["BulkOperationStatus"], final.get("ProcessedItemCount"), final.get("FailedItemCount"))
    assert outcome == ("COMPLETED_WITH_ERRORS", 3, 1), (
        f"status, processed and failed were {outcome!r}; expected one refused record of three "
        f"({final.get('FailureCode')!r} {final.get('FailureMessage')!r})"
    )

    keys = sorted(i["id"]["S"] for i in ddb.scan(TableName=table, ConsistentRead=True)["Items"])
    assert keys == ["listed", "unindexed"], f"the table holds keys {keys!r}"
    got = ddb.get_item(TableName=table, Key={"id": _UNINDEXED["id"]}, ConsistentRead=True).get("Item")
    assert got == _UNINDEXED, f"the record without an index key reads {got!r}"
    # Index reads are eventually consistent, so the scan is repeated until it converges.
    indexed = _index_ids(ddb, table, _wait_cap(ctx, 60.0), ["listed"])
    assert indexed == ["listed"], f"the index holds ids {indexed!r}, expected only 'listed'"

    objects = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=_REPORT_PREFIX) for o in page.get("Contents", [])]
    errors = [k for k in objects if "/errors/" in k]
    assert len(errors) == 1, f"{len(errors)} error report objects among {len(objects)}"
    partition = op_arn.split(":", 2)[1]
    source = f"arn:{partition}:s3:::{bucket}/{_SOURCE_KEY}"
    failed = _jsonl(s3.get_object(Bucket=bucket, Key=errors[0])["Body"].read())
    seen = [(r["itemLocation"]["inputSourceArn"], r["itemLocation"].get("itemIndex"),
             r.get("errorMessages")) for r in failed]
    want = [(source, 1, [_MISMATCH])]
    assert seen == want, f"the error report holds {seen!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
