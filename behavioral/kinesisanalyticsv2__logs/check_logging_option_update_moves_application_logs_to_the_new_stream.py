"""logging-option-update-moves-application-logs-to-the-new-stream."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "logging-option-update-moves-application-logs-to-the-new-stream"
GROUP = "cloudwatch-logging"
SERVICES = ["kinesisanalyticsv2", "logs"]

FLINK = "FLINK-1_20"
JOB_KEY = "code/log-target.zip"
START_BUDGET_S = 900.0
STOP_BUDGET_S = 420.0
LOG_BUDGET_S = 300.0

# Generated rows into the discarding sink: a job that runs, and logs, with no connector jar.
JOB = """\
from pyflink.table import EnvironmentSettings, TableEnvironment

tenv = TableEnvironment.create(EnvironmentSettings.in_streaming_mode())
tenv.execute_sql("CREATE TABLE gen (k INT) WITH ('connector' = 'datagen', 'rows-per-second' = '1')")
tenv.execute_sql("CREATE TABLE nowhere (k INT) WITH ('connector' = 'blackhole')")
tenv.execute_sql("INSERT INTO nowhere SELECT k FROM gen")
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _job_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("job.py", JOB)
    return buf.getvalue()


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _ceiling(ctx, want: float) -> float:
    """A wait ceiling inside the time the check has left, leaving room for teardown."""
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 180.0))


def _until_status(kda, app: str, target: str, budget_s: float, passing: tuple) -> dict:
    """Poll DescribeApplication until ``target``; a status outside ``passing`` fails at once."""
    deadline = time.monotonic() + budget_s
    while True:
        detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
        status = detail["ApplicationStatus"]
        if status == target:
            return detail
        if status not in passing:
            raise AssertionError(f"application reached {status!r} while awaiting {target!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"application still {status!r} after {budget_s:.0f} s")
        time.sleep(2)


def _remove_app(kda, app: str) -> None:
    """Force-stop the application if it runs, delete it and poll until it no longer describes."""
    detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    if detail["ApplicationStatus"] in ("STARTING", "UPDATING", "AUTOSCALING"):
        detail = _until_status(kda, app, "RUNNING", 300.0, ("STARTING", "UPDATING", "AUTOSCALING"))
    if detail["ApplicationStatus"] == "RUNNING":
        kda.stop_application(ApplicationName=app, Force=True)
    if detail["ApplicationStatus"] != "READY":
        _until_status(kda, app, "READY", 300.0, ("RUNNING", "STOPPING", "FORCE_STOPPING"))
    kda.delete_application(ApplicationName=app, CreateTimestamp=detail["CreateTimestamp"])
    deadline = time.monotonic() + 50
    while True:
        try:
            kda.describe_application(ApplicationName=app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("application still describes 50 s after its delete")
        time.sleep(2)


def _new_app(kda, role_arn: str, **params) -> dict:
    """CreateApplication, retried while the fresh role cannot yet be assumed by the service."""
    for attempt in range(10):
        try:
            return kda.create_application(**params, ServiceExecutionRole=role_arn)[
                "ApplicationDetail"]
        except ClientError as exc:
            if "assume the role" not in exc.response["Error"].get("Message", "") or attempt == 9:
                raise
            time.sleep(min(3 * (attempt + 1), 12))
    raise AssertionError("CreateApplication never ran")


def _events(logs, group: str, stream: str) -> list:
    """Every event in one log stream, read from its start."""
    out, token = [], None
    while True:
        kwargs = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            kwargs["nextToken"] = token
        page = logs.get_log_events(**kwargs)
        out += page["events"]
        if not page["events"] or page.get("nextForwardToken") == token:
            return out
        token = page["nextForwardToken"]


def _options(detail: dict) -> list:
    return [(o.get("CloudWatchLoggingOptionId"), o["LogStreamARN"])
            for o in detail.get("CloudWatchLoggingOptionDescriptions", [])]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateApplication's CloudWatchLoggingOptionUpdates re-points a logging option, by its id, to
    a new log stream under version 2 with version 1 keeping the first; once started, the app's log
    events arrive in the new stream and none in the first.
    """
    kda = ctx.client("kinesisanalyticsv2")
    logs = ctx.client("logs")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    bucket = ctx.unique_name("sim2real-xsvc-kdalog-").lower()
    role = ctx.unique_name("sim2real-xsvc-kdalog-")
    app = ctx.unique_name("sim2real-xsvc-kdalog-")
    group = ctx.unique_name("sim2real-xsvc-kdalog-")
    first, second = "first-target", "second-target"

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})
    s3.put_object(Bucket=bucket, Key=JOB_KEY, Body=_job_zip())

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=first)
    logs.create_log_stream(logGroupName=group, logStreamName=second)
    group_arn = next(g["arn"] for g in logs.describe_log_groups(
        logGroupNamePrefix=group)["logGroups"] if g["logGroupName"] == group)
    group_base = group_arn[:-2] if group_arn.endswith(":*") else group_arn
    first_arn = f"{group_base}:log-stream:{first}"
    second_arn = f"{group_base}:log-stream:{second}"

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, Tags=tag,
                               AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName="job-and-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:{partition}:s3:::{bucket}/{JOB_KEY}"},
            {"Effect": "Allow", "Action": ["logs:DescribeLogGroups"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["logs:DescribeLogStreams", "logs:PutLogEvents"],
             "Resource": [f"{group_base}:*", first_arn, second_arn]},
        ]}))

    made = _new_app(
        kda, role_arn, ApplicationName=app, RuntimeEnvironment=FLINK, Tags=tag,
        CloudWatchLoggingOptions=[{"LogStreamARN": first_arn}],
        ApplicationConfiguration={
            "ApplicationCodeConfiguration": {
                "CodeContentType": "ZIPFILE",
                "CodeContent": {"S3ContentLocation": {
                    "BucketARN": f"arn:{partition}:s3:::{bucket}", "FileKey": JOB_KEY}}},
            "EnvironmentProperties": {"PropertyGroups": [{
                "PropertyGroupId": "kinesis.analytics.flink.run.options",
                "PropertyMap": {"python": "job.py"}}]},
            "FlinkApplicationConfiguration": {
                "ParallelismConfiguration": {
                    "ConfigurationType": "CUSTOM", "Parallelism": 1, "ParallelismPerKPU": 1,
                    "AutoScalingEnabled": False},
                "MonitoringConfiguration": {
                    "ConfigurationType": "CUSTOM", "LogLevel": "INFO",
                    "MetricsLevel": "APPLICATION"}},
            "ApplicationSnapshotConfiguration": {"SnapshotsEnabled": False},
        })
    ctx.on_cleanup(_teardown(lambda: _remove_app(kda, app), "ResourceNotFoundException"))
    before = _options(made)
    assert [arn for _, arn in before] == [first_arn], (
        f"the new application lists {len(before)} logging option(s), not the first stream")
    option_id = before[0][0]
    assert isinstance(option_id, str) and re.fullmatch(r"\d+\.\d+", option_id), (
        "the logging option's CloudWatchLoggingOptionId is not of the form <number>.<number>")

    updated = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=made["ApplicationVersionId"],
        CloudWatchLoggingOptionUpdates=[{
            "CloudWatchLoggingOptionId": option_id, "LogStreamARNUpdate": second_arn}],
        # A Python application's update re-sends its code location, here unchanged.
        ApplicationConfigurationUpdate={"ApplicationCodeConfigurationUpdate": {
            "CodeContentTypeUpdate": "ZIPFILE",
            "CodeContentUpdate": {"S3ContentLocationUpdate": {
                "BucketARNUpdate": f"arn:{partition}:s3:::{bucket}", "FileKeyUpdate": JOB_KEY}}}},
    )["ApplicationDetail"]
    assert updated["ApplicationVersionId"] == made["ApplicationVersionId"] + 1, (
        f"the update moved the version to {updated['ApplicationVersionId']!r}")
    after = _options(kda.describe_application(ApplicationName=app)["ApplicationDetail"])
    assert after == [(option_id, second_arn)], (
        f"after the update the option reads {after!r}, expected the same id on the second stream")
    v1 = kda.describe_application_version(
        ApplicationName=app, ApplicationVersionId=made["ApplicationVersionId"])[
        "ApplicationVersionDetail"]
    assert [arn for _, arn in _options(v1)] == [first_arn], (
        "version 1 no longer records the first stream as its logging target")

    kda.start_application(ApplicationName=app, RunConfiguration={
        "ApplicationRestoreConfiguration": {"ApplicationRestoreType": "SKIP_RESTORE_FROM_SNAPSHOT"}})
    _until_status(kda, app, "RUNNING", _ceiling(ctx, START_BUDGET_S), ("READY", "STARTING"))
    deadline = time.monotonic() + _ceiling(ctx, LOG_BUDGET_S)
    landed = _events(logs, group, second)
    while not landed:
        if time.monotonic() > deadline:
            raise AssertionError("the running application wrote no event to the updated stream")
        time.sleep(2)
        landed = _events(logs, group, second)
    kda.stop_application(ApplicationName=app, Force=True)
    _until_status(kda, app, "READY", _ceiling(ctx, STOP_BUDGET_S), ("RUNNING", "STOPPING", "FORCE_STOPPING"))
    stray = _events(logs, group, first)
    assert stray == [], f"the replaced stream still received {len(stray)} event(s)"
    assert _events(logs, group, second), "the updated stream lost its events"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
