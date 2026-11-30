"""export-with-sse-aes256-writes-encrypted-dynamodb-json-items."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-with-sse-aes256-writes-encrypted-dynamodb-json-items"
GROUP = "export-encryption"
SERVICES = ["dynamodb", "s3"]

_EXPORT_WAIT_S = 1500
_SETUP_WAIT_S = 240

_ITEMS = [
    {"pk": {"S": "sku-1"}, "qty": {"N": "3"}, "sizes": {"L": [{"S": "small"}, {"S": "large"}]}},
    {"pk": {"S": "sku-2"}, "qty": {"N": "0"}, "note": {"S": "back-ordered"}},
    {"pk": {"S": "sku-3"}, "qty": {"N": "12"}, "active": {"BOOL": True}},
]


def _within(ctx, cap_s: float) -> float:
    """The wait cap, shortened to what the runner still allows the check."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 60.0))


def _settled_export(ddb, export_arn: str, wait_s: float) -> dict:
    deadline = time.monotonic() + wait_s
    while True:
        desc = ddb.describe_export(ExportArn=export_arn)["ExportDescription"]
        if desc["ExportStatus"] != "IN_PROGRESS":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the export was still IN_PROGRESS after {wait_s:.0f}s")
        time.sleep(2)


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_bucket(s3, bucket: str) -> None:
    """Empty the bucket page by page, then delete it."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3, bucket: str) -> None:
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _enable_recovery(ddb, table: str) -> None:
    """Point-in-time recovery refuses a just-created table until its backups are set up; retry."""
    delay = 2.0
    for n in range(1, 9):
        try:
            ddb.update_continuous_backups(
                TableName=table,
                PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException" or n == 8:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A point-in-time export asked for AES256 and DYNAMODB_JSON stores every data file and manifest
    SSE-S3 encrypted, and the gzipped data files hold exactly the table's items as typed JSON.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataExport.Output.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    table = ctx.unique_name("sim2real-xsvc-exp-aes-")
    bucket = ctx.unique_name("sim2real-xsvc-expaes-")
    prefix = "inventory"

    _make_bucket(ctx, s3, bucket)

    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    table_arn = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120})
    _enable_recovery(ddb, table)
    deadline = time.monotonic() + _SETUP_WAIT_S
    while True:
        pitr = ddb.describe_continuous_backups(TableName=table)["ContinuousBackupsDescription"]
        status = pitr.get("PointInTimeRecoveryDescription", {}).get("PointInTimeRecoveryStatus")
        if status == "ENABLED":
            break
        assert time.monotonic() < deadline, f"point-in-time recovery stayed {status!r}"
        time.sleep(2)

    for item in _ITEMS:
        ddb.put_item(TableName=table, Item=item)

    started = ddb.export_table_to_point_in_time(
        TableArn=table_arn, S3Bucket=bucket, S3Prefix=prefix,
        S3SseAlgorithm="AES256", ExportFormat="DYNAMODB_JSON",
    )["ExportDescription"]
    export_arn = started["ExportArn"]
    # The bucket must outlive the export's writes, so its delete waits for a terminal status.
    ctx.on_cleanup(lambda: _settled_export(ddb, export_arn, _within(ctx, 600)))

    done = _settled_export(ddb, export_arn, _within(ctx, _EXPORT_WAIT_S))
    assert (done["ExportStatus"], done.get("FailureCode")) == ("COMPLETED", None), (
        f"the export ended {done['ExportStatus']!r} with {done.get('FailureCode')!r}"
    )
    assert (done.get("S3SseAlgorithm"), done.get("ExportFormat"), done.get("ItemCount")) == (
        "AES256", "DYNAMODB_JSON", len(_ITEMS)
    ), f"the completed export reports {done!r}"

    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=f"{prefix}/AWSDynamoDB/") for o in page.get("Contents", [])]
    export_root = f"{prefix}/AWSDynamoDB/{export_arn.rsplit('/', 1)[1]}/"
    summary_key = f"{export_root}manifest-summary.json"
    files_key = f"{export_root}manifest-files.json"
    assert {summary_key, files_key} <= set(keys), (
        f"the bucket holds {sorted(keys)!r}, without both manifests under {export_root!r}"
    )

    summary = json.loads(s3.get_object(Bucket=bucket, Key=summary_key)["Body"].read())
    assert (summary.get("outputFormat"), summary.get("itemCount")) == (
        "DYNAMODB_JSON", len(_ITEMS)
    ), f"manifest-summary.json reports {summary!r}"

    lines = s3.get_object(Bucket=bucket, Key=files_key)["Body"].read().decode().splitlines()
    data_keys = [json.loads(line)["dataFileS3Key"] for line in lines if line.strip()]
    assert data_keys, f"manifest-files.json lists no data file: {lines!r}"

    exported = []
    for key in [summary_key, files_key, *data_keys]:
        head = s3.head_object(Bucket=bucket, Key=key)
        assert head.get("ServerSideEncryption") == "AES256", (
            f"{key!r} is stored with ServerSideEncryption {head.get('ServerSideEncryption')!r}"
        )
    for key in data_keys:
        raw = gzip.decompress(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
        exported.extend(json.loads(line)["Item"] for line in raw.decode().splitlines() if line)

    by_key = sorted(exported, key=lambda i: i["pk"]["S"])
    assert by_key == _ITEMS, f"the data files hold {by_key!r}, expected exactly {_ITEMS!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
