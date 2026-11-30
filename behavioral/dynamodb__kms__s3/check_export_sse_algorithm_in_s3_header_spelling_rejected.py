"""export-sse-algorithm-in-s3-header-spelling-rejected."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-sse-algorithm-in-s3-header-spelling-rejected"
GROUP = "export"
SERVICES = ["dynamodb", "kms", "s3"]

#: Upper bound on one full export; a small table still takes several minutes on AWS.
_EXPORT_CAP_S = 1500
_PREFIX = "kms-export"


def _budget_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(0.0, min(cap, left - 90))


def _refusal(fn, started: list) -> tuple:
    """(code, message) of the error ``fn`` raises; an accepted export is kept for cleanup and fails."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    started.append(out["ExportDescription"]["ExportArn"])
    raise AssertionError("the request was accepted and started an export")


def _retire_key(kms, s3, key_arn: str, bucket: str) -> None:
    """Schedules the key's deletion, but only once the bucket holding objects under it is gone."""
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("404", "NoSuchBucket"):
            raise
    else:
        raise AssertionError("the bucket still exists, so its key is left enabled")
    try:
        kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _empty_and_delete(ddb, s3, bucket: str, export_arns: list) -> None:
    deadline = time.monotonic() + 45
    for arn in export_arns:
        while ddb.describe_export(ExportArn=arn)["ExportDescription"]["ExportStatus"] == "IN_PROGRESS":
            if time.monotonic() >= deadline:
                raise AssertionError("an export is still writing; the bucket is left for later")
            time.sleep(2)
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _delete_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _enable_recovery(ddb, table: str, budget_s: float) -> None:
    """Turns point-in-time recovery on and waits until it reports ENABLED."""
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
        state = ddb.describe_continuous_backups(TableName=table)["ContinuousBackupsDescription"][
            "PointInTimeRecoveryDescription"]["PointInTimeRecoveryStatus"]
        if state == "ENABLED":
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"point-in-time recovery stayed {state!r}")
        time.sleep(2)


def _table_exports(ddb, table_arn: str) -> list:
    arns, token = [], {}
    while True:
        page = ddb.list_exports(TableArn=table_arn, **token)
        arns.extend(e["ExportArn"] for e in page.get("ExportSummaries", []))
        if not page.get("NextToken"):
            return arns
        token = {"NextToken": page["NextToken"]}


def _until_done(ddb, arn: str, budget_s: float) -> dict:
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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """S3SseAlgorithm takes KMS, not S3's 'aws:kms' header spelling, which is refused with no export
    started; KMS with S3SseKmsKeyId writes every export object under that customer key.
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    exports: list = []

    bucket = ctx.unique_name("sim2real-xsvc-ssekms-")
    key_arn = kms.create_key(
        Description=f"sim2real {CHECK}", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _retire_key(kms, s3, key_arn, bucket))

    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete(ddb, s3, bucket, exports))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    table = ctx.unique_name("sim2real-xsvc-ssekms-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    _enable_recovery(ddb, table, _budget_s(ctx, 180))

    stored = []
    for n in range(3):
        item = {"sku": {"S": f"sku-{n:03d}"}, "stock": {"N": str(n * 7)}}
        ddb.put_item(TableName=table, Item=item)
        stored.append(json.dumps(item, sort_keys=True))

    refused = _refusal(lambda: ddb.export_table_to_point_in_time(
        TableArn=table_arn, S3Bucket=bucket, S3Prefix=_PREFIX, ExportFormat="DYNAMODB_JSON",
        S3SseAlgorithm="aws:kms", S3SseKmsKeyId=key_arn,
    ), exports)
    assert refused == (
        "ValidationException",
        "1 validation error detected: Value 'aws:kms' at 's3SseAlgorithm' failed to satisfy "
        "constraint: Member must satisfy enum value set: [AES256, KMS]",
    ), f"S3SseAlgorithm 'aws:kms' was refused with {refused!r}"
    listed = _table_exports(ddb, table_arn)
    assert listed == [], f"the refused request left {len(listed)} export(s) on the table"

    started = ddb.export_table_to_point_in_time(
        TableArn=table_arn, S3Bucket=bucket, S3Prefix=_PREFIX, ExportFormat="DYNAMODB_JSON",
        S3SseAlgorithm="KMS", S3SseKmsKeyId=key_arn,
    )["ExportDescription"]
    exports.append(started["ExportArn"])

    done = _until_done(ddb, started["ExportArn"], _budget_s(ctx, _EXPORT_CAP_S))
    assert done["ExportStatus"] == "COMPLETED", (
        f"the KMS export ended {done['ExportStatus']!r}: {done.get('FailureCode')!r} "
        f"{done.get('FailureMessage')!r}"
    )
    assert (done.get("S3SseAlgorithm"), done.get("S3SseKmsKeyId") == key_arn) == ("KMS", True), (
        f"DescribeExport reports S3SseAlgorithm {done.get('S3SseAlgorithm')!r}, key matches "
        f"{done.get('S3SseKmsKeyId') == key_arn!r}"
    )
    after = _table_exports(ddb, table_arn)
    assert after == [started["ExportArn"]], (
        f"the table lists {len(after)} export(s); only the accepted one should exist"
    )

    written_keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=f"{_PREFIX}/"):
        written_keys.extend(o["Key"] for o in page.get("Contents", []))
    assert any(k.endswith(".json.gz") for k in written_keys), (
        f"no data file was written under the prefix: {written_keys!r}"
    )
    off_key = {}
    for k in written_keys:
        head = s3.head_object(Bucket=bucket, Key=k)
        if head.get("ServerSideEncryption") != "aws:kms" or head.get("SSEKMSKeyId") != key_arn:
            off_key[k] = head.get("ServerSideEncryption")
    assert not off_key, f"export objects not under the requested key (key: algorithm): {off_key!r}"

    summary = json.loads(s3.get_object(Bucket=bucket, Key=done["ExportManifest"])["Body"].read())
    rows = []
    for line in s3.get_object(Bucket=bucket, Key=summary["manifestFilesS3Key"])[
            "Body"].read().decode().splitlines():
        if not line.strip():
            continue
        blob = s3.get_object(Bucket=bucket, Key=json.loads(line)["dataFileS3Key"])["Body"].read()
        rows.extend(json.dumps(json.loads(r)["Item"], sort_keys=True)
                    for r in gzip.decompress(blob).decode().splitlines() if r.strip())
    assert sorted(rows) == sorted(stored), (
        f"the decrypted export differs from the table: {sorted(set(rows) ^ set(stored))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
