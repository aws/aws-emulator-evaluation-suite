"""filtered-export-key-condition-on-two-partitions-rejected."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filtered-export-key-condition-on-two-partitions-rejected"
GROUP = "export-filter"
SERVICES = ["dynamodb", "s3"]

_ROWS = [("acme", "inv-001", "40"), ("acme", "inv-002", "15"), ("acme", "ord-001", "9"),
         ("globex", "inv-001", "70")]
_NAMES = {"#t": "tenant", "#r": "ref"}


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 60.0))


def _export_settled(ddb, arn: str, wait_s: float) -> dict:
    stop = time.monotonic() + wait_s
    while True:
        desc = ddb.describe_export(ExportArn=arn)["ExportDescription"]
        if desc["ExportStatus"] != "IN_PROGRESS":
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"export still IN_PROGRESS after {wait_s:.0f}s")
        time.sleep(2)


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _remove_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _turn_on_pitr(ddb, table: str) -> None:
    """Continuous backups can be briefly unavailable on a new table; retry a bounded number of times."""
    pause = 2.0
    for attempt in range(8):
        try:
            ddb.update_continuous_backups(
                TableName=table,
                PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    stop = time.monotonic() + 300
    while True:
        desc = ddb.describe_continuous_backups(TableName=table)["ContinuousBackupsDescription"]
        state = desc.get("PointInTimeRecoveryDescription", {}).get("PointInTimeRecoveryStatus")
        if state == "ENABLED":
            return
        assert time.monotonic() < stop, f"point-in-time recovery stayed {state!r}"
        time.sleep(2)


def _exports_of(ddb, table_arn: str) -> list:
    found, token = [], None
    while True:
        page = ddb.list_exports(TableArn=table_arn, **({"NextToken": token} if token else {}))
        found += [s["ExportArn"] for s in page.get("ExportSummaries", [])]
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An export filter whose key condition names two partition key values is refused and starts no
    export, while one partition with a sort-key prefix exports exactly those items to S3.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataExport.Filtered.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    table = ctx.unique_name("sim2real-xsvc-fltexp-")
    bucket = ctx.unique_name("sim2real-xsvc-fltexp-")

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    table_arn = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "tenant", "KeyType": "HASH"},
                   {"AttributeName": "ref", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "tenant", "AttributeType": "S"},
                              {"AttributeName": "ref", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    _turn_on_pitr(ddb, table)
    for tenant, ref, amount in _ROWS:
        ddb.put_item(TableName=table, Item={"tenant": {"S": tenant}, "ref": {"S": ref},
                                            "amount": {"N": amount}})

    def _export(spec: dict, prefix: str) -> dict:
        out = ddb.export_table_to_point_in_time(
            TableArn=table_arn, S3Bucket=bucket, S3Prefix=prefix, ExportFormat="DYNAMODB_JSON",
            FilterSpecification=spec,
        )["ExportDescription"]
        arn = out["ExportArn"]
        # The bucket must outlive the export's writes.
        ctx.on_cleanup(lambda: _export_settled(ddb, arn, _budget(ctx, 600)))
        return out

    two_partitions = {
        "KeyConditionExpression": "#t = :a OR #t = :g",
        "ExpressionAttributeNames": {"#t": "tenant"},
        "ExpressionAttributeValues": {":a": {"S": "acme"}, ":g": {"S": "globex"}},
    }
    try:
        accepted = _export(two_partitions, "refused")
        refusal = None
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    assert refusal is not None, f"the two-partition key condition was accepted: {accepted!r}"
    assert refusal == (
        "ValidationException",
        "Invalid Request: Invalid KeyConditionExpression: Invalid comparison operator for a key "
        "condition: OR",
    ), f"the two-partition key condition was refused with {refusal!r}"
    listed = _exports_of(ddb, table_arn)
    assert listed == [], f"the refused request left {len(listed)} export(s) on the table"

    one_partition = {
        "KeyConditionExpression": "#t = :a AND begins_with(#r, :p)",
        "ExpressionAttributeNames": _NAMES,
        "ExpressionAttributeValues": {":a": {"S": "acme"}, ":p": {"S": "inv-"}},
    }
    control = _export(one_partition, "acme")
    done = _export_settled(ddb, control["ExportArn"], _budget(ctx, 1500))
    assert (done["ExportStatus"], done.get("FailureCode")) == ("COMPLETED", None), (
        f"the single-partition export ended {done['ExportStatus']!r} "
        f"with {done.get('FailureCode')!r}: {done.get('FailureMessage')!r}"
    )
    expected = [
        {"tenant": {"S": t}, "ref": {"S": r}, "amount": {"N": n}}
        for t, r, n in _ROWS if t == "acme" and r.startswith("inv-")
    ]
    assert done.get("ItemCount") == len(expected), (
        f"DescribeExport counts {done.get('ItemCount')!r} items, expected {len(expected)}"
    )
    assert _exports_of(ddb, table_arn) == [control["ExportArn"]], (
        "the table lists exports other than the single-partition one"
    )

    root = f"acme/AWSDynamoDB/{control['ExportArn'].rsplit('/', 1)[1]}/"
    lines = s3.get_object(Bucket=bucket, Key=f"{root}manifest-files.json")["Body"].read()
    data_keys = [json.loads(line)["dataFileS3Key"] for line in lines.decode().splitlines()
                 if line.strip()]
    exported = []
    for key in data_keys:
        raw = gzip.decompress(s3.get_object(Bucket=bucket, Key=key)["Body"].read()).decode()
        exported += [json.loads(line)["Item"] for line in raw.splitlines() if line.strip()]
    got = sorted(exported, key=lambda i: i["ref"]["S"])
    assert got == expected, f"the export wrote {got!r}, expected exactly {expected!r}"
    refused_objs = s3.list_objects_v2(Bucket=bucket, Prefix="refused/").get("KeyCount")
    assert refused_objs == 0, f"the refused export's prefix holds {refused_objs!r} object(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
