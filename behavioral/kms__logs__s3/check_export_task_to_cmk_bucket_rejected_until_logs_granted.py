"""export-task-to-cmk-bucket-rejected-until-logs-granted."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-task-to-cmk-bucket-rejected-until-logs-granted"
GROUP = "export-encryption"
SERVICES = ["kms", "logs", "s3"]

_PREFIX = "cmk-export"
_TERMINAL = ("COMPLETED", "CANCELLED", "FAILED")
_UNGRANTED = ("AccessDeniedException",
              "GetBucketAcl call on the given bucket failed. Please check if CloudWatch Logs has "
              "been granted permission to perform this operation.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of a refused call; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, expected a refusal: {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version in the bucket, then the bucket."""
    try:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        for page in pages:
            doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                      for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _task(logs, task_id: str) -> dict:
    return logs.describe_export_tasks(taskId=task_id)["exportTasks"][0]


def _settle_task(logs, task_id: str) -> None:
    """Cancel the export task unless it already ended, then wait for a terminal status."""
    if _task(logs, task_id)["status"]["code"] not in _TERMINAL:
        try:
            logs.cancel_export_task(taskId=task_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidOperationException":
                raise
    deadline = time.monotonic() + 45
    while True:
        if _task(logs, task_id)["status"]["code"] in _TERMINAL:
            return
        if time.monotonic() > deadline:
            raise AssertionError("the export task did not reach a terminal status during cleanup")
        time.sleep(2)


def _own_tasks(logs, group: str) -> list[str]:
    """Ids of every export task, across pages, that exports this check's log group."""
    ids, token = [], None
    while True:
        page = logs.describe_export_tasks(**({"nextToken": token} if token else {}))
        ids += [t["taskId"] for t in page["exportTasks"] if t.get("logGroupName") == group]
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data", "resource:account-singleton:logs-export-task")
def run(ctx) -> None:
    """CreateExportTask to an SSE-KMS bucket is refused until the bucket grants CloudWatch Logs;
    the granted export then completes and its objects are encrypted under that bucket's key.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/S3ExportTasksConsole.html
    """
    kms = ctx.client("kms")
    logs = ctx.client("logs")
    s3 = ctx.client("s3")
    logs_principal = f"logs.{ctx.region}.amazonaws.com"

    key = kms.create_key(
        Description="sim2real export bucket key", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda kid=key["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7),
        "NotFoundException"))
    partition = key["Arn"].split(":")[1]
    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default", Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "OwnerAdmin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "LogsExportWrites", "Effect": "Allow", "Principal": {"Service": logs_principal},
             "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*"},
        ],
    }))

    bucket = ctx.unique_name("sim2real-xsvc-cmkexp").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms",
                                               "KMSMasterKeyID": key["Arn"]},
        "BucketKeyEnabled": False}]})

    group = ctx.unique_name("sim2real-xsvc-cmkexp")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="exported")
    start_ms = int(time.time() * 1000)
    lines = [f"export line {i} {group}" for i in range(3)]
    logs.put_log_events(logGroupName=group, logStreamName="exported", logEvents=[
        {"timestamp": start_ms + i, "message": m} for i, m in enumerate(lines)])
    window = {"logGroupName": group, "fromTime": start_ms - 60_000, "to": start_ms + 60_000,
              "destination": bucket, "destinationPrefix": _PREFIX}

    refusal = _refusal(lambda: logs.create_export_task(**window))
    assert refusal == _UNGRANTED, (
        f"exporting to the ungranted bucket gave {refusal!r}")
    assert _own_tasks(logs, group) == [], "the refused export still left a task for the group"

    src = {"StringEquals": {"aws:SourceAccount": ctx.account},
           "ArnLike": {"aws:SourceArn": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:*"}}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "LogsAcl", "Effect": "Allow", "Principal": {"Service": logs_principal},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}",
             "Condition": src},
            {"Sid": "LogsWrite", "Effect": "Allow", "Principal": {"Service": logs_principal},
             "Action": "s3:PutObject", "Resource": f"arn:{partition}:s3:::{bucket}/{_PREFIX}/*",
             "Condition": {**src, "StringEquals": {**src["StringEquals"],
                                                   "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))

    # A new bucket policy can take a few seconds to reach the bucket's ACL check.
    for attempt in range(8):
        try:
            first = logs.create_export_task(**window)["taskId"]
            break
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if got != _UNGRANTED or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda t=first: _settle_task(logs, t))

    # Fresh events become exportable only after a delay, so an export that finds none is re-run.
    issued, task_id, data_keys = [first], first, []
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(900.0, max(60.0, left - 120))
    while True:
        status = _task(logs, task_id)["status"]["code"]
        if status in _TERMINAL:
            assert status == "COMPLETED", f"the granted export ended {status!r}, expected COMPLETED"
            data_keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
                Bucket=bucket, Prefix=f"{_PREFIX}/{task_id}/") for o in page.get("Contents", [])
                if o["Key"].endswith(".gz")]
            if data_keys or len(issued) >= 8 or time.monotonic() > deadline:
                break
            # poll-interval: fresh events take minutes to become exportable; space re-exports out.
            time.sleep(min(10 * 2 ** (len(issued) - 1), 60))
            task_id = logs.create_export_task(**window)["taskId"]
            issued.append(task_id)
            ctx.on_cleanup(lambda t=task_id: _settle_task(logs, t))
        elif time.monotonic() > deadline:
            break
        time.sleep(2)
    everything = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                  for o in page.get("Contents", [])]
    assert data_keys, (
        f"{len(issued)} completed export(s) wrote no .gz object under their task prefix; the "
        f"bucket holds {len(everything)} object(s), {sum(k.endswith('.gz') for k in everything)} .gz")
    assert sorted(_own_tasks(logs, group)) == sorted(issued), (
        "the group's export tasks differ from the ones this check started")
    exported: list[str] = []
    for k in data_keys:
        obj = s3.get_object(Bucket=bucket, Key=k)
        assert (obj.get("ServerSideEncryption"), obj.get("SSEKMSKeyId")) == ("aws:kms", key["Arn"]), (
            f"an exported object is encrypted {obj.get('ServerSideEncryption')!r} under "
            f"{'the bucket key' if obj.get('SSEKMSKeyId') == key['Arn'] else 'another key'}")
        exported += gzip.decompress(obj["Body"].read()).decode().splitlines()
    messages = [line.split(" ", 1)[1] for line in exported]
    assert messages == lines, f"the exported objects hold {messages!r}, expected {lines!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
