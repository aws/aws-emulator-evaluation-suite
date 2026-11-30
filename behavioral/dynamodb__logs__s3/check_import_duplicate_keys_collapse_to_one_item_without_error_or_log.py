"""import-duplicate-keys-collapse-to-one-item-without-error-or-log."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-duplicate-keys-collapse-to-one-item-without-error-or-log"
GROUP = "import"
SERVICES = ["dynamodb", "logs", "s3"]

IMPORT_LOGS = "/aws-dynamodb/imports"
DUP_VALUES = ["dup-v1", "dup-v2", "dup-v3"]
TAG = [{"Key": "sim2real", "Value": "import-duplicate-keys"}]


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, shortened to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 15.0))


def _source_lines() -> bytes:
    rows = [{"Item": {"pk": {"S": "dup"}, "v": {"S": v}}} for v in DUP_VALUES]
    rows.insert(1, {"Item": {"pk": {"S": "solo"}, "v": {"S": "solo-v"}}})
    return b"".join(json.dumps(r).encode() + b"\n" for r in rows)


def _remove_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _import_streams(logs, import_id: str) -> list:
    try:
        pages = logs.get_paginator("describe_log_streams").paginate(
            logGroupName=IMPORT_LOGS, logStreamNamePrefix=import_id)
        return [s["logStreamName"] for p in pages for s in p["logStreams"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _import_events(logs, import_id: str) -> list:
    """The import's log events as dicts carrying message, stream, timestamp and ingestionTime."""
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=IMPORT_LOGS, logStreamNamePrefix=import_id)
        return [e for p in pages for e in p["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _finish_import_then_drop(ddb, logs, table: str, import_arn: str):
    """A cleanup that waits for the import to end, deletes its table and its own log streams."""

    def run_cleanup() -> None:
        deadline = time.monotonic() + 900
        while ddb.describe_import(ImportArn=import_arn)["ImportTableDescription"][
                "ImportStatus"] in ("IN_PROGRESS", "CANCELLING"):
            if time.monotonic() > deadline:
                raise AssertionError("the import had not ended 900 s into cleanup")
            time.sleep(2)
        while True:
            try:
                status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
                status = None
                break
            if status != "CREATING":
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"table still CREATING after its import ended: {status!r}")
            time.sleep(2)
        if status is not None:
            try:
                ddb.delete_table(TableName=table)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            ddb.get_waiter("table_not_exists").wait(
                TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
        for stream in _import_streams(logs, import_arn.rsplit("/", 1)[-1]):
            try:
                logs.delete_log_stream(logGroupName=IMPORT_LOGS, logStreamName=stream)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise

    return run_cleanup


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Import source rows sharing one key collapse into one item holding one of their values;
    they are counted as imported, never in ErrorCount, and add no event to the import's log.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataImport.Validation.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-impdup-")

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **where)
    ctx.on_cleanup(lambda: _remove_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": TAG})
    s3.put_object(Bucket=name, Key="src/rows.json", Body=_source_lines())

    started = ddb.import_table(
        S3BucketSource={"S3Bucket": name, "S3KeyPrefix": "src/"},
        InputFormat="DYNAMODB_JSON",
        TableCreationParameters={
            "TableName": name, "BillingMode": "PAY_PER_REQUEST",
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
        },
    )["ImportTableDescription"]
    import_arn = started["ImportArn"]
    ctx.on_cleanup(_finish_import_then_drop(ddb, logs, name, import_arn))
    table_arn = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{name}"
    shaped = re.fullmatch(re.escape(f"{table_arn}/import/") + r"([0-9A-Za-z-]+)", import_arn)
    assert shaped, f"ImportArn is not shaped <table arn>/import/<id>: {import_arn!r}"
    import_id = shaped.group(1)

    deadline = time.monotonic() + _budget_s(ctx, 1500.0)
    while True:
        desc = ddb.describe_import(ImportArn=import_arn)["ImportTableDescription"]
        if desc["ImportStatus"] not in ("IN_PROGRESS", "CANCELLING"):
            ended_at = time.monotonic()
            break
        assert time.monotonic() < deadline, "the import was still IN_PROGRESS at the deadline"
        time.sleep(2)

    assert desc["ImportStatus"] == "COMPLETED", (
        f"import ended {desc['ImportStatus']!r} ({desc.get('FailureCode')!r}), expected COMPLETED")
    tallies = (desc.get("ProcessedItemCount"), desc.get("ImportedItemCount"), desc.get("ErrorCount"))
    assert tallies == (4, 4, 0), (
        f"(processed, imported, errors) is {tallies!r} for four rows over two keys, "
        "expected (4, 4, 0): an overwritten duplicate is neither dropped nor an error")

    items = ddb.scan(TableName=name, ConsistentRead=True)["Items"]
    by_key = {i["pk"]["S"]: i["v"]["S"] for i in items}
    assert sorted(by_key) == ["dup", "solo"] and len(items) == 2, (
        f"the table holds keys {sorted(by_key)!r} in {len(items)} items, expected dup and solo once")
    assert by_key["dup"] in DUP_VALUES and by_key["solo"] == "solo-v", (
        f"dup holds {by_key['dup']!r} (expected one of {DUP_VALUES!r}), solo {by_key['solo']!r}")

    start_line = f"Starting to import data for {import_arn}"
    log_deadline = time.monotonic() + _budget_s(ctx, 300.0)
    events = _import_events(logs, import_id)
    while start_line not in [e["message"] for e in events]:
        assert time.monotonic() < log_deadline, (
            f"the import's start event never reached {IMPORT_LOGS}; its events are {events!r}")
        time.sleep(2)
        events = _import_events(logs, import_id)
    start = next(e for e in events if e["message"] == start_line)
    lag_s = max(0.0, (start["ingestionTime"] - start["timestamp"]) / 1000.0)

    # Any event about the duplicate rows is emitted before the import ends; the start event's own
    # measured delivery lag L bounds its arrival, so absence is held for at least 3L past the end.
    hold_until = ended_at + max(3 * lag_s, 10.0)
    reads = []
    while True:
        reads.append([e["message"] for e in _import_events(logs, import_id)])
        if time.monotonic() >= hold_until:
            break
        time.sleep(2)
    assert all(r == [start_line] for r in reads), (
        f"the import's log events across {len(reads)} reads, held past its end for three times "
        f"its start event's {lag_s:.1f}s delivery lag, were {reads!r}; expected only its start "
        "event")
    per_stream = {
        stream: [e["message"] for e in logs.get_log_events(
            logGroupName=IMPORT_LOGS, logStreamName=stream, startFromHead=True)["events"]]
        for stream in _import_streams(logs, import_id)}
    held = sorted(m for msgs in per_stream.values() for m in msgs)
    assert held == [start_line] and per_stream.get(start["logStreamName"]) == [start_line], (
        f"read stream by stream, the import's {len(per_stream)} log streams hold {held!r}; "
        "expected only its start event")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
