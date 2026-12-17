"""update-of-a-running-application-to-a-new-code-package-restarts-on-it."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-of-a-running-application-to-a-new-code-package-restarts-on-it"
GROUP = "code-update"
SERVICES = ["kinesis", "kinesisanalyticsv2"]

RUNTIME = "FLINK-1_20"
SOURCE_GROUP = "SourceStream"
CODE_KEY = "app/job.zip"
NEXT_KEY = "app/job-next.zip"
START_BUDGET_S = 900.0
STOP_BUDGET_S = 420.0

# Rows from Flink's built-in generator into its built-in discarding sink: no connector to package.
PROGRAM = """\
from pyflink.table import EnvironmentSettings, TableEnvironment

t_env = TableEnvironment.create(EnvironmentSettings.in_streaming_mode())
t_env.execute_sql("CREATE TABLE src (v BIGINT) WITH ('connector' = 'datagen', 'rows-per-second' = '2')")
t_env.execute_sql("CREATE TABLE sink (v BIGINT) WITH ('connector' = 'blackhole')")
t_env.execute_sql("INSERT INTO sink SELECT v FROM src")
"""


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


def _package(rate: int) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", PROGRAM.replace("'rows-per-second' = '2'",
                                                    f"'rows-per-second' = '{rate}'"))
    return out.getvalue()


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _deadline(ctx, ceiling: float) -> float:
    """Seconds to spend on a wait: the ceiling, held inside what is left of the check's budget."""
    left = ctx.time_left()
    return ceiling if left is None else max(30.0, min(ceiling, left - 150.0))


def _settle(kda, app: str, want: str, budget_s: float, passing: tuple[str, ...]) -> dict:
    """Poll DescribeApplication until ``want``; any status outside ``passing`` fails at once."""
    stop_at = time.monotonic() + budget_s
    while True:
        detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
        status = detail["ApplicationStatus"]
        if status == want:
            return detail
        if status not in passing:
            raise AssertionError(f"the application reached {status!r} while waiting for {want!r}")
        if time.monotonic() > stop_at:
            raise AssertionError(f"the application is still {status!r} after {budget_s:.0f} s")
        time.sleep(2)


def _remove_app(kda, app: str) -> None:
    """Stop a running application, delete it and poll until it no longer describes."""
    detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    if detail["ApplicationStatus"] in ("STARTING", "UPDATING", "AUTOSCALING"):
        detail = _settle(kda, app, "RUNNING", 300.0, ("STARTING", "UPDATING", "AUTOSCALING"))
    if detail["ApplicationStatus"] == "RUNNING":
        kda.stop_application(ApplicationName=app, Force=True)
    if detail["ApplicationStatus"] != "READY":
        _settle(kda, app, "READY", 300.0, ("RUNNING", "STOPPING", "FORCE_STOPPING"))
    kda.delete_application(ApplicationName=app, CreateTimestamp=detail["CreateTimestamp"])
    stop_at = time.monotonic() + 120
    while True:
        try:
            kda.describe_application(ApplicationName=app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop_at:
            raise AssertionError(f"application {app!r} still describes 120 s after its delete")
        time.sleep(2)


def _new_app(kda, role_arn: str, **params) -> dict:
    """CreateApplication, retried while the new role is not yet assumable by the service."""
    for attempt in range(10):
        try:
            return kda.create_application(
                RuntimeEnvironment=RUNTIME, ServiceExecutionRole=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}], **params)["ApplicationDetail"]
        except ClientError as exc:
            if "privileges to assume the role" not in exc.response["Error"].get("Message", "") \
                    or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("CreateApplication was never attempted")


def _operation(kda, app: str, operation_id: str, budget_s: float) -> dict:
    """Poll DescribeApplicationOperation until the operation leaves IN_PROGRESS."""
    stop_at = time.monotonic() + budget_s
    while True:
        info = kda.describe_application_operation(
            ApplicationName=app, OperationId=operation_id)["ApplicationOperationInfoDetails"]
        if info["OperationStatus"] != "IN_PROGRESS":
            return info
        if time.monotonic() > stop_at:
            raise AssertionError(f"operation {info['Operation']!r} still IN_PROGRESS after "
                                 f"{budget_s:.0f} s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Pointing a RUNNING Flink job at a new code package answers with the job UPDATING, a restart
    that ends as a SUCCESSFUL operation from version 1 to 2 with the job RUNNING again on the new
    package and its Kinesis stream property kept, while version 1 still records the first package.
    """
    kinesis = ctx.client("kinesis")
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    stream = ctx.unique_name("sim2real-xsvc-kdaskip-")
    bucket = ctx.unique_name("sim2real-xsvc-kdaskip-").lower()
    role = ctx.unique_name("sim2real-xsvc-kdaskip-")
    app = ctx.unique_name("sim2real-xsvc-kdaskip-")

    kinesis.create_stream(StreamName=stream, ShardCount=1)
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    kinesis.add_tags_to_stream(StreamName=stream, Tags={"sim2real": CHECK})
    stream_arn = kinesis.describe_stream_summary(
        StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    arn_shape = re.fullmatch(
        rf"arn:(aws[a-z-]*):kinesis:{re.escape(ctx.region)}:{re.escape(ctx.account)}:stream/"
        rf"{re.escape(stream)}", stream_arn)
    assert arn_shape, (
        f"DescribeStreamSummary reports a {len(stream_arn)}-character stream ARN that is not "
        "arn:<partition>:kinesis:<region>:<account>:stream/<name>")
    partition = arn_shape.group(1)

    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=CODE_KEY, Body=_package(2))

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"}}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="job-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:{partition}:s3:::{bucket}/app/*"},
        ],
    }))

    made = _new_app(kda, role_arn, ApplicationName=app, ApplicationConfiguration={
        "ApplicationCodeConfiguration": {
            "CodeContent": {"S3ContentLocation": {
                "BucketARN": f"arn:{partition}:s3:::{bucket}", "FileKey": CODE_KEY}},
            "CodeContentType": "ZIPFILE"},
        "EnvironmentProperties": {"PropertyGroups": [
            {"PropertyGroupId": "kinesis.analytics.flink.run.options",
             "PropertyMap": {"python": "main.py"}},
            {"PropertyGroupId": SOURCE_GROUP, "PropertyMap": {"stream.arn": stream_arn}}]},
        "FlinkApplicationConfiguration": {"ParallelismConfiguration": {
            "ConfigurationType": "CUSTOM", "Parallelism": 1, "ParallelismPerKPU": 1,
            "AutoScalingEnabled": False}},
        "ApplicationSnapshotConfiguration": {"SnapshotsEnabled": False},
    })
    ctx.on_cleanup(_teardown(lambda: _remove_app(kda, app), "ResourceNotFoundException"))
    assert made["ApplicationStatus"] == "READY", (
        f"a new application reports status {made['ApplicationStatus']!r}, expected READY")

    kda.start_application(ApplicationName=app, RunConfiguration={
        "ApplicationRestoreConfiguration": {"ApplicationRestoreType": "SKIP_RESTORE_FROM_SNAPSHOT"}})
    running = _settle(kda, app, "RUNNING", _deadline(ctx, START_BUDGET_S), ("READY", "STARTING"))
    assert running["ApplicationVersionId"] == 1, (
        f"the started application runs version {running['ApplicationVersionId']!r}, expected 1")

    s3.put_object(Bucket=bucket, Key=NEXT_KEY, Body=_package(3))
    updated = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate={"ApplicationCodeConfigurationUpdate": {
            "CodeContentUpdate": {"S3ContentLocationUpdate": {"FileKeyUpdate": NEXT_KEY}}}})
    assert updated["ApplicationDetail"]["ApplicationVersionId"] == 2, (
        f"the code update produced version {updated['ApplicationDetail']['ApplicationVersionId']!r}")
    assert updated["ApplicationDetail"]["ApplicationStatus"] == "UPDATING", (
        f"updating the code of a RUNNING application answers status "
        f"{updated['ApplicationDetail']['ApplicationStatus']!r}, expected UPDATING")

    op = _operation(kda, app, updated["OperationId"], _deadline(ctx, START_BUDGET_S))
    assert (op["Operation"], op["OperationStatus"]) == ("UpdateApplication", "SUCCESSFUL"), (
        f"the code update's operation reads {op['Operation']!r} {op['OperationStatus']!r}")
    assert op.get("ApplicationVersionChangeDetails") == {
        "ApplicationVersionUpdatedFrom": 1, "ApplicationVersionUpdatedTo": 2}, (
        f"the code update's operation records {op.get('ApplicationVersionChangeDetails')!r}")

    detail = _settle(kda, app, "RUNNING", _deadline(ctx, START_BUDGET_S), ("UPDATING",))
    assert detail["ApplicationVersionId"] == 2, (
        f"the restarted application runs version {detail['ApplicationVersionId']!r}, expected 2")
    location = detail["ApplicationConfigurationDescription"][
        "ApplicationCodeConfigurationDescription"]["CodeContentDescription"][
        "S3ApplicationCodeLocationDescription"]
    assert location == {"BucketARN": f"arn:{partition}:s3:::{bucket}", "FileKey": NEXT_KEY}, (
        f"the restarted application reads its code from {location!r}")
    groups = {g["PropertyGroupId"]: g["PropertyMap"] for g in detail[
        "ApplicationConfigurationDescription"]["EnvironmentPropertyDescriptions"][
        "PropertyGroupDescriptions"]}
    live_arn = kinesis.describe_stream_summary(
        StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    assert groups.get(SOURCE_GROUP) == {"stream.arn": live_arn}, (
        f"after the code update the stream group reads {groups.get(SOURCE_GROUP)!r}")

    earlier = kda.describe_application_version(ApplicationName=app, ApplicationVersionId=1)[
        "ApplicationVersionDetail"]["ApplicationConfigurationDescription"][
        "ApplicationCodeConfigurationDescription"]["CodeContentDescription"][
        "S3ApplicationCodeLocationDescription"]
    assert earlier.get("FileKey") == CODE_KEY, (
        f"version 1 now reads its code from {earlier!r}, expected the first package")

    kda.stop_application(ApplicationName=app, Force=True)
    stopped = _settle(kda, app, "READY", _deadline(ctx, STOP_BUDGET_S),
                      ("RUNNING", "STOPPING", "FORCE_STOPPING"))
    assert stopped["ApplicationVersionId"] == 2, (
        f"stopping moved the application to version {stopped['ApplicationVersionId']!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
