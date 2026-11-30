"""filtered-export-key-attribute-in-filter-beside-key-condition-rejected."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filtered-export-key-attribute-in-filter-beside-key-condition-rejected"
GROUP = "export"
SERVICES = ["dynamodb", "s3"]

#: Upper bound on one full export; a small table still takes several minutes on AWS.
_EXPORT_CAP_S = 1500
_PREFIX = "filtered"
_NAMES = {"#t": "tenant", "#o": "order", "#st": "state"}

_ROWS = [
    ("acme", "o-1", "open", "keep"),
    ("acme", "o-2", "closed", "drop"),
    ("acme", "o-3", "open", "keep"),
    ("globex", "o-1", "open", "other tenant"),
]


def _budget_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(0.0, min(cap, left - 90))


def _rejected(fn, started: list) -> tuple:
    """(code, message) ``fn`` is refused with; an accepted export is kept for cleanup and fails."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    started.append(out["ExportDescription"]["ExportArn"])
    raise AssertionError("the filtered export was accepted")


def _clear_bucket(ddb, s3, bucket: str, export_arns: list) -> None:
    deadline = time.monotonic() + 45
    for arn in export_arns:
        while ddb.describe_export(ExportArn=arn)["ExportDescription"]["ExportStatus"] == "IN_PROGRESS":
            if time.monotonic() >= deadline:
                raise AssertionError("an export is still writing; the bucket is left for later")
            time.sleep(2)
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            gone = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if gone:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": gone, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _table_gone(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _pitr(ddb, table: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ddb.update_continuous_backups(
                TableName=table,
                PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException":
                raise
            if time.monotonic() >= deadline:
                raise
            time.sleep(2)
    while True:
        status = ddb.describe_continuous_backups(TableName=table)["ContinuousBackupsDescription"][
            "PointInTimeRecoveryDescription"]["PointInTimeRecoveryStatus"]
        if status == "ENABLED":
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"point-in-time recovery stayed {status!r}")
        time.sleep(2)


def _exports_of(ddb, table_arn: str) -> list:
    found, token = [], {}
    while True:
        page = ddb.list_exports(TableArn=table_arn, **token)
        found.extend(e["ExportArn"] for e in page.get("ExportSummaries", []))
        if not page.get("NextToken"):
            return found
        token = {"NextToken": page["NextToken"]}


def _wait_export(ddb, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        desc = ddb.describe_export(ExportArn=arn)["ExportDescription"]
        if desc["ExportStatus"] != "IN_PROGRESS":
            return desc
        if time.monotonic() >= deadline:
            raise AssertionError(f"the export was still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A filtered export whose FilterExpression names a key attribute beside a KeyConditionExpression
    is refused with no export; on a non-key attribute it exports only the matching, projected items.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataExport.Filtered.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    exports: list = []

    bucket = ctx.unique_name("sim2real-xsvc-filtexp-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _clear_bucket(ddb, s3, bucket, exports))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    table = ctx.unique_name("sim2real-xsvc-filtexp-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "tenant", "AttributeType": "S"},
                              {"AttributeName": "order", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "tenant", "KeyType": "HASH"},
                   {"AttributeName": "order", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _table_gone(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    _pitr(ddb, table, _budget_s(ctx, 180))

    for tenant, order, state, note in _ROWS:
        ddb.put_item(TableName=table, Item={
            "tenant": {"S": tenant}, "order": {"S": order},
            "state": {"S": state}, "note": {"S": note},
        })
    expected = sorted(
        json.dumps({"tenant": {"S": t}, "order": {"S": o}, "state": {"S": s}}, sort_keys=True)
        for t, o, s, _ in _ROWS if t == "acme" and s == "open"
    )

    refused = _rejected(lambda: ddb.export_table_to_point_in_time(
        TableArn=table_arn, S3Bucket=bucket, S3Prefix=_PREFIX, ExportFormat="DYNAMODB_JSON",
        FilterSpecification={
            "KeyConditionExpression": "#t = :t",
            "FilterExpression": "#o = :o",
            "ExpressionAttributeNames": {"#t": "tenant", "#o": "order"},
            "ExpressionAttributeValues": {":t": {"S": "acme"}, ":o": {"S": "o-1"}},
        },
    ), exports)
    assert refused == (
        "ValidationException",
        "Invalid Request: Invalid FilterExpression: key attributes are not allowed in the "
        "filter expression when a KeyConditionExpression is present: order",
    ), f"a key attribute in the filter beside a key condition was refused with {refused!r}"
    listed = _exports_of(ddb, table_arn)
    assert listed == [], f"the refused request left {len(listed)} export(s) on the table"

    accepted = ddb.export_table_to_point_in_time(
        TableArn=table_arn, S3Bucket=bucket, S3Prefix=_PREFIX, ExportFormat="DYNAMODB_JSON",
        FilterSpecification={
            "KeyConditionExpression": "#t = :t",
            "FilterExpression": "#st = :open",
            "ProjectionExpression": "#t, #o, #st",
            "ExpressionAttributeNames": _NAMES,
            "ExpressionAttributeValues": {":t": {"S": "acme"}, ":open": {"S": "open"}},
        },
    )["ExportDescription"]
    exports.append(accepted["ExportArn"])

    done = _wait_export(ddb, accepted["ExportArn"], _budget_s(ctx, _EXPORT_CAP_S))
    assert done["ExportStatus"] == "COMPLETED", (
        f"the filtered export ended {done['ExportStatus']!r}: {done.get('FailureCode')!r} "
        f"{done.get('FailureMessage')!r}"
    )
    applied = done.get("FilterSpecification") or {}
    assert (applied.get("KeyConditionExpression"), applied.get("FilterExpression")) == (
        "#t = :t", "#st = :open"), f"DescribeExport reports the filter {applied!r}"
    after = _exports_of(ddb, table_arn)
    assert after == [accepted["ExportArn"]], (
        f"the table lists {len(after)} export(s); only the accepted one should exist"
    )

    summary = json.loads(s3.get_object(Bucket=bucket, Key=done["ExportManifest"])["Body"].read())
    assert summary.get("itemCount") == len(expected), (
        f"the summary itemCount is {summary.get('itemCount')!r}, expected {len(expected)!r}"
    )
    got = []
    for line in s3.get_object(Bucket=bucket, Key=summary["manifestFilesS3Key"])[
            "Body"].read().decode().splitlines():
        if not line.strip():
            continue
        blob = s3.get_object(Bucket=bucket, Key=json.loads(line)["dataFileS3Key"])["Body"].read()
        got.extend(json.dumps(json.loads(r)["Item"], sort_keys=True)
                   for r in gzip.decompress(blob).decode().splitlines() if r.strip())
    assert sorted(got) == expected, (
        f"the filtered export wrote {sorted(got)!r}, expected only {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
