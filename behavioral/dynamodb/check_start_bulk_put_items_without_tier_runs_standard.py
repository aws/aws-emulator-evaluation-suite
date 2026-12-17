"""start-bulk-put-items-without-tier-runs-standard."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-bulk-put-items-without-tier-runs-standard"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_DONE = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain_bucket(s3, bucket: str) -> None:
    """Delete every object and then the bucket, backing off while a late report lands."""
    for attempt in range(7):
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
            if code != "BucketNotEmpty" or attempt == 6:
                raise
            time.sleep(min(2 ** attempt, 20))


def _drop(ddb, name: str) -> None:
    _teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException")()
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _terminal(ddb, arns: dict, budget_s: float) -> dict:
    """Poll each operation with backoff until all are terminal: {label: description}."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    out: dict = {}
    while True:
        for label, arn in arns.items():
            if label not in out:
                d = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
                if d["BulkOperationStatus"] in _DONE:
                    out[label] = d
        if len(out) == len(arns):
            return out
        if time.monotonic() > deadline:
            raise AssertionError(f"only {sorted(out)!r} reached a terminal status in time")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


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


def _settle(ddb, arn: str) -> None:
    """Cancel the operation if it still runs, then wait until it is terminal."""
    d = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if d["BulkOperationStatus"] not in _DONE:
        _cancel(ddb, arn, _DONE, "ResourceNotFoundException")
    _terminal(ddb, {"op": arn}, 240.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A bulk put started without PerformanceTier is described as STANDARD and loads its items,
    while one started ACCELERATED keeps that tier: the omitted tier defaults rather than echoes.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.HowItWorks.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpi-tier-")
    tables = {"default": ctx.unique_name("sim2real-bpi-dflt-"),
              "accelerated": ctx.unique_name("sim2real-bpi-accl-")}

    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _drain_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    rows = {"heron": "2", "plover": "3", "avocet": "5"}
    lines = "".join(json.dumps({"Item": {"id": {"S": k}, "w": {"N": v}}}) + "\n"
                    for k, v in rows.items())
    s3.put_object(Bucket=bucket, Key="load/data-0.json", Body=lines.encode())

    for name in tables.values():
        ddb.create_table(TableName=name, KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
                         AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
                         BillingMode="PAY_PER_REQUEST",
                         Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(lambda n=name: _drop(ddb, n))
    for name in tables.values():
        ddb.get_waiter("table_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    tier_arg = {"default": {}, "accelerated": {"PerformanceTier": "ACCELERATED"}}
    arns = {}
    for label, name in tables.items():
        desc = ddb.start_bulk_put_items(
            ClientToken=str(uuid.uuid4()), TableName=name,
            InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "load/",
                                  "InputFormat": "DYNAMODB_JSON"},
            OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": f"out-{label}/",
                                   "OutputType": ["ERROR"]},
            **tier_arg[label])["BulkOperationDescription"]
        arns[label] = desc["BulkOperationArn"]
        ctx.on_cleanup(lambda a=desc["BulkOperationArn"]: _settle(ddb, a))

    left = ctx.time_left()
    left = 900.0 if left is None else left
    final = _terminal(ddb, arns, max(60.0, left - 150.0))
    tiers = {label: final[label].get("PerformanceTier") for label in tables}
    assert tiers == {"default": "STANDARD", "accelerated": "ACCELERATED"}, (
        f"the operations are described with tiers {tiers!r}")

    for label, name in tables.items():
        d = final[label]
        assert (d["BulkOperationStatus"], d.get("FailedItemCount")) == ("COMPLETED", 0), (
            f"the {label} operation ended {d['BulkOperationStatus']!r} with "
            f"{d.get('FailedItemCount')!r} failed, code {d.get('FailureCode')!r}")
        held = ddb.scan(TableName=name, ConsistentRead=True)["Items"]
        loaded = {i["id"]["S"]: i["w"]["N"] for i in held}
        assert loaded == rows, f"the {label} operation loaded {loaded!r}, expected {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
