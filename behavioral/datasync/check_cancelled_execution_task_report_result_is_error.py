"""cancelled-execution-task-report-result-is-error."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "cancelled-execution-task-report-result-is-error"
GROUP = "task-report"
SERVICES = ["datasync"]

# One S3-to-S3 execution launches, prepares, transfers and verifies within this.
_EXECUTION_BUDGET_S = 600.0
_PAYLOAD = {"north.csv": b"lat,lon\n1,2\n" * 40, "south.csv": b"lat,lon\n3,4\n" * 25}
_ONLY_NORTH = [{"FilterType": "SIMPLE_PATTERN", "Value": "/north*"}]
_ONLY_SOUTH = [{"FilterType": "SIMPLE_PATTERN", "Value": "/south*"}]
_FINISHED = ("SUCCESS", "ERROR")


def _shaped(pattern: str, value: str, what: str) -> str:
    """Return ``value`` once it matches the whole ``pattern``; anything else fails the check."""
    assert re.fullmatch(pattern, value), f"{what} {value!r} is not shaped like {pattern!r}"
    return value


def _make_bucket(ctx, s3, label: str) -> str:
    name = ctx.unique_name(f"sim2real-dsr-{label}-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=name: _wipe_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _wipe_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=name, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=name)


def _transfer_role(ctx, iam, buckets: list) -> str:
    """A role DataSync assumes, scoped to the check's own buckets."""
    name = ctx.unique_name("sim2real-dsr-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "datasync.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=name: _drop_role(iam, r))
    arns = [f"arn:aws:s3:::{b}" for b in buckets] + [f"arn:aws:s3:::{b}/*" for b in buckets]
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:GetBucketLocation",
                    "s3:ListBucket",
                    "s3:ListBucketMultipartUploads",
                    "s3:GetObject",
                    "s3:GetObjectTagging",
                    "s3:PutObject",
                    "s3:PutObjectTagging",
                    "s3:DeleteObject",
                    "s3:AbortMultipartUpload",
                ],
                "Resource": arns,
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="transfer-buckets", PolicyDocument=json.dumps(access))
    return arn


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _bucket_location(ctx, ds, bucket: str, role_arn: str) -> str:
    """CreateLocationS3 tests the role, so a fresh role is retried until IAM has propagated it."""
    pause = 2.0
    for attempt in range(10):
        try:
            arn = ds.create_location_s3(
                S3BucketArn=f"arn:aws:s3:::{bucket}",
                S3Config={"BucketAccessRoleArn": role_arn},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["LocationArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
            continue
        ctx.on_cleanup(lambda a=arn: ds.delete_location(LocationArn=a))
        return _shaped(rf"arn:aws:datasync:{ctx.region}:{ctx.account}:location/loc-[0-9a-f]+", arn, "LocationArn")
    raise AssertionError(f"no S3 location could be created for {bucket!r}")


def _settled(ctx, ds, execution_arn: str) -> dict:
    """Poll DescribeTaskExecution until the execution is SUCCESS or ERROR."""
    left = ctx.time_left()
    limit = _EXECUTION_BUDGET_S if left is None else min(_EXECUTION_BUDGET_S, max(left - 30.0, 10.0))
    end = time.monotonic() + limit
    pause = 2.0
    while True:
        seen = ds.describe_task_execution(TaskExecutionArn=execution_arn)
        if seen["Status"] in _FINISHED:
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"execution still {seen['Status']!r} after {limit:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _start(ctx, ds, task_arn: str, **options) -> str:
    arn = ds.start_task_execution(TaskArn=task_arn, **options)["TaskExecutionArn"]
    ctx.on_cleanup(lambda e=arn: _end_execution(ctx, ds, e))
    return _shaped(re.escape(task_arn) + r"/execution/exec-[0-9a-f]+", arn, "TaskExecutionArn")


def _end_execution(ctx, ds, execution_arn: str) -> None:
    """Stop an execution the body left running and wait for it to finish before its task goes."""
    if ds.describe_task_execution(TaskExecutionArn=execution_arn)["Status"] not in _FINISHED:
        ds.cancel_task_execution(TaskExecutionArn=execution_arn)
    _settled(ctx, ds, execution_arn)


def _summaries(keys: list, execution_id: str) -> list:
    """The summary report keys written for one execution."""
    return [k for k in keys if k.startswith("audit/Summary-Reports/") and execution_id in k and k.endswith(".json")]


def _report_written(ctx, ds, s3, execution_arn: str, bucket: str, execution_id: str) -> tuple:
    """Poll until the execution's report result is final and its summary report is listed."""
    left = ctx.time_left()
    limit = _EXECUTION_BUDGET_S if left is None else min(_EXECUTION_BUDGET_S, max(left - 30.0, 10.0))
    end = time.monotonic() + limit
    pause = 2.0
    while True:
        seen = ds.describe_task_execution(TaskExecutionArn=execution_arn)
        keys = []
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="audit/"):
            keys += [item["Key"] for item in page.get("Contents", [])]
        if seen["ReportResult"]["Status"] in _FINISHED and _summaries(keys, execution_id):
            return seen, keys
        if time.monotonic() > end:
            raise AssertionError(
                f"report result still {seen['ReportResult']!r} with {len(keys)} report keys after {limit:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A queued execution cancelled before it runs reports its task report as ERROR with no report
    written, while the execution it waited on writes a summary report under its own execution prefix.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ds = ctx.client("datasync")

    origin = _make_bucket(ctx, s3, "from")
    target = _make_bucket(ctx, s3, "to")
    reports = _make_bucket(ctx, s3, "rpt")
    for key, body in _PAYLOAD.items():
        s3.put_object(Bucket=origin, Key=key, Body=body)
    role_arn = _transfer_role(ctx, iam, [origin, target, reports])
    from_loc = _bucket_location(ctx, ds, origin, role_arn)
    to_loc = _bucket_location(ctx, ds, target, role_arn)
    task_arn = ds.create_task(
        SourceLocationArn=from_loc,
        DestinationLocationArn=to_loc,
        Name=ctx.unique_name("sim2real-dsr-task-"),
        Options={"LogLevel": "OFF"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TaskArn"]
    ctx.on_cleanup(lambda t=task_arn: ds.delete_task(TaskArn=t))
    _shaped(rf"arn:aws:datasync:{ctx.region}:{ctx.account}:task/task-[0-9a-f]+", task_arn, "TaskArn")

    report_to = {
        "Destination": {
            "S3": {"Subdirectory": "audit", "S3BucketArn": f"arn:aws:s3:::{reports}", "BucketAccessRoleArn": role_arn}
        },
        "OutputType": "SUMMARY_ONLY",
    }
    kept_arn = _start(ctx, ds, task_arn, TaskReportConfig=report_to, Includes=_ONLY_NORTH)
    # Started while the first runs with other filters, it waits in the task's queue.
    dropped_arn = _start(ctx, ds, task_arn, TaskReportConfig=report_to, Includes=_ONLY_SOUTH)
    assert dropped_arn != kept_arn, "the queued execution was given the running execution's ARN"
    ds.cancel_task_execution(TaskExecutionArn=dropped_arn)
    kept_id = _shaped(r"exec-[0-9a-f]+", kept_arn.rsplit("/", 1)[1], "the reported execution's id")
    dropped_id = _shaped(r"exec-[0-9a-f]+", dropped_arn.rsplit("/", 1)[1], "the cancelled execution's id")

    kept = _settled(ctx, ds, kept_arn)
    assert kept["Status"] == "SUCCESS", f"the reported execution ended {kept['Status']!r}: {kept.get('Result')!r}"
    kept, keys = _report_written(ctx, ds, s3, kept_arn, reports, kept_id)
    assert kept["ReportResult"]["Status"] == "SUCCESS", (
        f"the succeeded execution's report ended {kept['ReportResult']!r}"
    )
    written = _summaries(keys, kept_id)
    assert len(written) == 1, f"expected one summary report for the succeeded execution, {len(written)} of {len(keys)} keys"

    dropped = _settled(ctx, ds, dropped_arn)
    assert dropped["Status"] == "ERROR", f"the cancelled execution ended {dropped['Status']!r}"
    verdict = dropped["ReportResult"]
    assert verdict["Status"] == "ERROR", f"the cancelled execution's report ended {verdict!r}"
    reason = (verdict["ErrorCode"], verdict["ErrorDetail"])
    assert reason == ("TaskReportNoReportsGenerated", "Execution error occurred prior to generating any task reports"), (
        f"the cancelled execution's report result is {verdict!r}"
    )
    assert dropped["TaskReportConfig"]["OutputType"] == "SUMMARY_ONLY", (
        f"the cancelled execution lost its report configuration: {dropped.get('TaskReportConfig')!r}"
    )
    stray = [k for k in keys if dropped_id in k]
    assert stray == [], f"the cancelled execution wrote {len(stray)} report objects"

    summary = json.loads(s3.get_object(Bucket=reports, Key=written[0])["Body"].read())
    named = (summary["AccountId"], summary["TaskExecutionId"], summary["OverallStatus"])
    assert named == (ctx.account, kept_id, "SUCCESS"), (
        f"the summary names status {summary['OverallStatus']!r} and its own execution: {named[1] == kept_id}"
    )
    ends = (summary["SourceLocation"]["LocationId"], summary["DestinationLocation"]["LocationId"])
    assert ends == (from_loc.rsplit("/", 1)[1], to_loc.rsplit("/", 1)[1]), (
        "the summary does not name the task's source and destination locations"
    )
    moved = (summary["Result"]["FilesTransferred"], summary["Result"]["BytesTransferred"])
    assert moved == (1, len(_PAYLOAD["north.csv"])), f"the summary reports (files, bytes) {moved!r}"
    assert summary["Filters"]["Includes"] == _ONLY_NORTH, f"the summary reports filters {summary['Filters']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
