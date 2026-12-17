"""running-application-code-update-restarts-the-job-from-the-new-package."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'running-application-code-update-restarts-the-job-from-the-new-package'
GROUP = 'code-updates'
SERVICES = ['kinesisanalyticsv2']

_RUNTIME = "FLINK-1_20"
_KEY = "stream-job.zip"
_BUDGET_S = 1500.0
_VERSION_ID = re.compile(r"^[A-Za-z0-9._-]{16,}$")

# Generated rows into a discarding sink, on connectors bundled with Flink; the job name is the
# only thing that differs between the two packages.
_SOURCE = """\
from pyflink.table import EnvironmentSettings, TableEnvironment

t_env = TableEnvironment.create(EnvironmentSettings.in_streaming_mode())
t_env.get_config().set("pipeline.name", {name!r})
t_env.execute_sql("CREATE TABLE gen (v BIGINT) WITH ('connector' = 'datagen', 'rows-per-second' = '1')")
t_env.execute_sql("CREATE TABLE sink (v BIGINT) WITH ('connector' = 'blackhole')")
t_env.execute_sql("INSERT INTO sink SELECT v FROM gen")
"""


def _bundle(job_name: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE.format(name=job_name))
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _cap(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    left = _BUDGET_S if left is None else left
    return max(30.0, min(ceiling, left - 150.0))


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        gone = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if gone:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": gone})
    s3.delete_bucket(Bucket=bucket)


def _status(kda, app: str) -> str:
    return kda.describe_application(ApplicationName=app)["ApplicationDetail"]["ApplicationStatus"]


def _finish_operation(kda, app: str, op_id: str, budget_s: float) -> dict:
    """Poll an application operation until it leaves IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        op = kda.describe_application_operation(ApplicationName=app, OperationId=op_id)[
            "ApplicationOperationInfoDetails"]
        if op["OperationStatus"] != "IN_PROGRESS":
            return op
        if time.monotonic() >= deadline:
            raise AssertionError(f"operation {op['Operation']!r} still IN_PROGRESS after "
                                 f"{budget_s:.0f}s")
        time.sleep(2)


def _until_running(kda, app: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = _status(kda, app)
        if status == "RUNNING":
            return
        if status not in ("STARTING", "UPDATING", "AUTOSCALING") or time.monotonic() >= deadline:
            raise AssertionError(f"application settled at {status!r}, expected RUNNING")
        time.sleep(2)


def _stop_then_delete(kda, app: str, budget_s: float) -> None:
    """Force-stop, delete once READY, and wait until DescribeApplication no longer finds it."""
    deadline = time.monotonic() + budget_s
    while True:
        detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
        status = detail["ApplicationStatus"]
        if status == "READY":
            kda.delete_application(ApplicationName=app, CreateTimestamp=detail["CreateTimestamp"])
            break
        if status == "RUNNING":
            kda.stop_application(ApplicationName=app, Force=True)
        if time.monotonic() >= deadline:
            raise AssertionError(f"application still {status!r} when its delete was due")
        time.sleep(2)
    while time.monotonic() < deadline:
        try:
            _status(kda, app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"application still present {budget_s:.0f}s after its delete")


def _logged(logs, group: str, term: str, budget_s: float) -> int:
    """Poll the application's log group until an event mentions ``term``; the count seen."""
    deadline = time.monotonic() + budget_s
    pattern = json.dumps(term)
    while True:
        kwargs = {"logGroupName": group, "filterPattern": pattern}
        hits = 0
        for _ in range(20):
            page = logs.filter_log_events(**kwargs)
            hits += len(page.get("events", []))
            if hits or "nextToken" not in page:
                break
            kwargs["nextToken"] = page["nextToken"]
        if hits:
            return hits
        if time.monotonic() >= deadline:
            raise AssertionError(f"no log event named job {term!r} within {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Updating a RUNNING application to a new object version of its code package restarts it,
    and the job that comes back up is the one the new package defines.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/earlier.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-kdarun-").lower()
    region_cfg = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **region_cfg)
    ctx.on_cleanup(_teardown(lambda: _purge(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    marker = ctx.unique_name("job-")
    old_name, new_name = f"{marker}-before", f"{marker}-after"
    old_version = s3.put_object(Bucket=bucket, Key=_KEY, Body=_bundle(old_name))["VersionId"]
    assert old_version != "null" and _VERSION_ID.match(old_version), (
        f"an upload to a versioned bucket returned version id {old_version!r}")

    group = ctx.unique_name("/sim2real/kdarun-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="application")

    role = ctx.unique_name("sim2real-kdarun-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    part = role_arn.split(":")[1]
    groups_arn = f"arn:{part}:logs:{ctx.region}:{ctx.account}:log-group"
    iam.put_role_policy(RoleName=role, PolicyName="job", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:{part}:s3:::{bucket}/{_KEY}"},
            {"Effect": "Allow", "Action": "logs:DescribeLogGroups",
             "Resource": f"{groups_arn}:*"},
            {"Effect": "Allow", "Action": ["logs:DescribeLogStreams", "logs:PutLogEvents"],
             "Resource": f"{groups_arn}:{group}:*"},
        ]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="job"),
                             "NoSuchEntity"))

    app = ctx.unique_name("sim2real-kdarun-")
    bucket_arn = f"arn:{part}:s3:::{bucket}"
    for attempt in range(8):
        try:
            kda.create_application(
                ApplicationName=app, RuntimeEnvironment=_RUNTIME, ServiceExecutionRole=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
                CloudWatchLoggingOptions=[{"LogStreamARN":
                                           f"{groups_arn}:{group}:log-stream:application"}],
                ApplicationConfiguration={
                    "ApplicationCodeConfiguration": {
                        "CodeContentType": "ZIPFILE",
                        "CodeContent": {"S3ContentLocation": {
                            "BucketARN": bucket_arn, "FileKey": _KEY,
                            "ObjectVersion": old_version}}},
                    "ApplicationSnapshotConfiguration": {"SnapshotsEnabled": False},
                    "FlinkApplicationConfiguration": {"MonitoringConfiguration": {
                        "ConfigurationType": "CUSTOM", "LogLevel": "INFO",
                        "MetricsLevel": "APPLICATION"}},
                    "EnvironmentProperties": {"PropertyGroups": [{
                        "PropertyGroupId": "kinesis.analytics.flink.run.options",
                        "PropertyMap": {"python": "main.py"}}]}})
            break
        except ClientError as exc:
            # A role this new may not be assumable by the service for a few seconds.
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "role" not in err.get("Message", ""):
                raise
            if attempt == 7:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(_teardown(lambda: _stop_then_delete(kda, app, 600.0),
                             "ResourceNotFoundException"))

    started = kda.start_application(ApplicationName=app, RunConfiguration={
        "ApplicationRestoreConfiguration": {"ApplicationRestoreType": "SKIP_RESTORE_FROM_SNAPSHOT"}})
    op = _finish_operation(kda, app, started["OperationId"], _cap(ctx, 600.0))
    assert op["OperationStatus"] == "SUCCESSFUL", (
        f"the start ended {op['OperationStatus']!r}: {op.get('OperationFailureDetails')!r}")
    _until_running(kda, app, _cap(ctx, 300.0))
    _logged(logs, group, old_name, _cap(ctx, 300.0))

    before = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    new_version = s3.put_object(Bucket=bucket, Key=_KEY, Body=_bundle(new_name))["VersionId"]
    assert new_version != "null" and _VERSION_ID.match(new_version), (
        f"a second upload to a versioned bucket returned version id {new_version!r}")
    assert new_version != old_version, (
        "two uploads of one key in a versioned bucket shared a version id")
    updated = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=before["ApplicationVersionId"],
        ApplicationConfigurationUpdate={"ApplicationCodeConfigurationUpdate": {
            "CodeContentUpdate": {"S3ContentLocationUpdate": {
                "BucketARNUpdate": bucket_arn, "FileKeyUpdate": _KEY,
                "ObjectVersionUpdate": new_version}}}})
    assert updated["ApplicationDetail"]["ApplicationVersionId"] == (
        before["ApplicationVersionId"] + 1), (
        f"the code update moved the application from version {before['ApplicationVersionId']!r} "
        f"to {updated['ApplicationDetail']['ApplicationVersionId']!r}")

    op = _finish_operation(kda, app, updated["OperationId"], _cap(ctx, 600.0))
    assert (op["Operation"], op["OperationStatus"]) == ("UpdateApplication", "SUCCESSFUL"), (
        f"the update operation reads {op['Operation']!r} {op['OperationStatus']!r}: "
        f"{op.get('OperationFailureDetails')!r}")
    _until_running(kda, app, _cap(ctx, 300.0))

    _logged(logs, group, new_name, _cap(ctx, 300.0))
    after = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    code = after["ApplicationConfigurationDescription"]["ApplicationCodeConfigurationDescription"][
        "CodeContentDescription"]["S3ApplicationCodeLocationDescription"]
    assert (after["ApplicationStatus"], code.get("ObjectVersion") == new_version) == (
        "RUNNING", True), (
        f"after the update the application is {after['ApplicationStatus']!r} and names the new "
        f"upload: {code.get('ObjectVersion') == new_version}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
