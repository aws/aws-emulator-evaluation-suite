"""bulk-put-items-uncompressed-object-under-gzip-declaration-rejected."""
from __future__ import annotations

import gzip
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-uncompressed-object-under-gzip-declaration-rejected"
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


def _lines(*keys: str) -> bytes:
    return "".join(json.dumps({"Item": {"pk": {"S": k}, "src": {"S": "load"}}},
                              separators=(",", ":")) + "\n" for k in keys).encode()


def _report(s3, bucket: str, prefix: str) -> tuple:
    """(every key under ``prefix``, the error rows the gzip error files hold)."""
    keys = sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix) for o in page.get("Contents", []))
    rows = []
    for key in keys:
        if "/errors/" in key:
            raw = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            rows += [json.loads(x) for x in gzip.decompress(raw).decode().splitlines() if x]
    return keys, rows


def _start_gzip(ddb, table: str, bucket: str, source: str, results: str) -> str:
    return ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()),
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": source,
                              "InputFormat": "DYNAMODB_JSON", "InputCompressionType": "GZIP"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": results,
                               "OutputType": ["ERROR"]},
    )["BulkOperationDescription"]["BulkOperationArn"]


def _item(ddb, table: str, key: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Under InputCompressionType GZIP an uncompressed object fails the run with ValidationException:
    none of its records is written, its error row names the object with no item index, and a gzip
    object under the same declaration loads.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpgzmis-").lower()
    table = ctx.unique_name("sim2real-bpgzmis-t-")

    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="plain/records.json", Body=_lines("p1", "p2"))
    s3.put_object(Bucket=bucket, Key="packed/records.json.gz", Body=gzip.compress(_lines("g1", "g2")))

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    arn = _start_gzip(ddb, table, bucket, "plain/", "bad-run")
    ctx.on_cleanup(lambda a=arn: _settle_operation(ddb, a))
    done = _until_done(ctx, ddb, arn)
    summary = (done["BulkOperationStatus"], done.get("FailureCode"), done.get("FailedItemCount"))
    assert summary == ("FAILED", "ValidationException", 1), (
        f"(status, failure code, failed items) was {summary!r}; expected "
        "('FAILED', 'ValidationException', 1)"
    )
    partition = arn.split(":")[1]
    keys, rows = _report(s3, bucket, "bad-run")
    want = [{"itemLocation": {"inputSourceArn": f"arn:{partition}:s3:::{bucket}/plain/records.json"},
             "errorMessages": ["The S3 object could not be decompressed"]}]
    assert rows == want, f"the error report under {keys!r} held rows {rows!r}, expected {want!r}"
    written = [k for k in ("p1", "p2") if _item(ddb, table, k) is not None]
    assert written == [], f"records of the undecompressable object were written: {written!r}"

    good = _start_gzip(ddb, table, bucket, "packed/", "good-run")
    ctx.on_cleanup(lambda a=good: _settle_operation(ddb, a))
    fine = _until_done(ctx, ddb, good)
    outcome = (fine["BulkOperationStatus"], fine.get("FailedItemCount"))
    assert outcome == ("COMPLETED", 0), (
        f"the gzip object under the same declaration ended {outcome!r} with failure code "
        f"{fine.get('FailureCode')!r}; expected ('COMPLETED', 0)"
    )
    loaded = {k: _item(ddb, table, k) for k in ("g1", "g2")}
    expected = {k: {"pk": {"S": k}, "src": {"S": "load"}} for k in ("g1", "g2")}
    assert loaded == expected, f"the gzip records read back as {loaded!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
