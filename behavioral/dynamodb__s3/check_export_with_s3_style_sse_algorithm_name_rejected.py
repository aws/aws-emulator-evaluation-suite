"""export-with-s3-style-sse-algorithm-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-with-s3-style-sse-algorithm-name-rejected"
GROUP = "export-encryption"
SERVICES = ["dynamodb", "s3"]

_EXPORT_WAIT_S = 1500
_SETUP_WAIT_S = 240


def _within(ctx, cap_s: float) -> float:
    """The wait cap, shortened to what the runner still allows the check."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 60.0))


def _final_status(ddb, export_arn: str, wait_s: float) -> dict:
    deadline = time.monotonic() + wait_s
    while True:
        desc = ddb.describe_export(ExportArn=export_arn)["ExportDescription"]
        if desc["ExportStatus"] != "IN_PROGRESS":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"export still IN_PROGRESS after {wait_s:.0f}s")
        time.sleep(2)


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _remove_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if batch:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _table_exports(ddb, table_arn: str) -> list:
    out, token = [], None
    while True:
        kwargs = {"TableArn": table_arn, **({"NextToken": token} if token else {})}
        page = ddb.list_exports(**kwargs)
        out.extend(page.get("ExportSummaries", []))
        token = page.get("NextToken")
        if not token:
            return out


def _turn_on_pitr(ddb, table: str) -> None:
    """Enable point-in-time recovery, retrying while a new table's backups are still enabling."""
    pause = 2.0
    for attempt in range(8):
        try:
            ddb.update_continuous_backups(
                TableName=table,
                PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
            )
            return
        except ClientError as exc:
            busy = exc.response["Error"]["Code"] == "ContinuousBackupsUnavailableException"
            if not busy or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ExportTableToPointInTime refuses S3's own SSE algorithm spelling 'aws:kms' and starts no
    export, while the same request with the documented value AES256 starts one that completes.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ExportTableToPointInTime.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    table = ctx.unique_name("sim2real-xsvc-exp-alg-")
    bucket = ctx.unique_name("sim2real-xsvc-expalg-")

    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    table_arn = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120})
    _turn_on_pitr(ddb, table)
    deadline = time.monotonic() + _SETUP_WAIT_S
    while True:
        desc = ddb.describe_continuous_backups(TableName=table)["ContinuousBackupsDescription"]
        pitr = desc.get("PointInTimeRecoveryDescription", {}).get("PointInTimeRecoveryStatus")
        if pitr == "ENABLED":
            break
        assert time.monotonic() < deadline, f"point-in-time recovery stayed {pitr!r}"
        time.sleep(2)
    ddb.put_item(TableName=table, Item={"id": {"S": "row-1"}, "v": {"N": "1"}})

    def export(algorithm: str) -> dict:
        return ddb.export_table_to_point_in_time(
            TableArn=table_arn, S3Bucket=bucket, S3Prefix="alg",
            S3SseAlgorithm=algorithm, ExportFormat="DYNAMODB_JSON",
        )["ExportDescription"]

    try:
        accepted = export("aws:kms")
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda: _final_status(ddb, accepted["ExportArn"], _within(ctx, 600)))
        raise AssertionError(f"the 'aws:kms' spelling was accepted: {accepted!r}")
    expected = (
        "1 validation error detected: Value 'aws:kms' at 's3SseAlgorithm' failed to satisfy "
        "constraint: Member must satisfy enum value set: [AES256, KMS]"
    )
    assert refused == ("ValidationException", expected), (
        f"an export naming S3SseAlgorithm 'aws:kms' was refused with {refused!r}"
    )

    assert _table_exports(ddb, table_arn) == [], "the refused request still listed an export"
    stored = s3.list_objects_v2(Bucket=bucket).get("KeyCount")
    assert stored == 0, f"the refused request still wrote {stored!r} object(s) to the bucket"

    control = export("AES256")
    ctx.on_cleanup(lambda: _final_status(ddb, control["ExportArn"], _within(ctx, 600)))
    final = _final_status(ddb, control["ExportArn"], _within(ctx, _EXPORT_WAIT_S))
    assert (final["ExportStatus"], final.get("S3SseAlgorithm")) == ("COMPLETED", "AES256"), (
        f"the AES256 control export ended {final['ExportStatus']!r} "
        f"with {final.get('FailureCode')!r}"
    )
    listed = [e["ExportArn"] for e in _table_exports(ddb, table_arn)]
    assert listed == [control["ExportArn"]], (
        f"the table lists {len(listed)} export(s); expected only the control export"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
