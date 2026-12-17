"""enhanced-snapshot-of-running-application-describes-lists-and-deletes."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enhanced-snapshot-of-running-application-describes-lists-and-deletes"
GROUP = "enhanced-snapshots"
SERVICES = ["kinesisanalyticsv2"]

_RUNTIME = "FLINK-1_20"
_START_BUDGET_S = 900.0
_SNAPSHOT_BUDGET_S = 420.0
_STOP_BUDGET_S = 420.0
# The failure a capture reports while the job's tasks are still being deployed.
_CAPTURE_NOT_READY = {
    "ErrorCode": "ApplicationStateCaptureFailed",
    "ErrorString": "The application state could not be captured. If logging is enabled, check "
                   "the application's CloudWatch logs for details, then retry.",
}

# A streaming job on connectors bundled with Flink: generated rows into a discarding sink.
_JOB = """\
from pyflink.table import EnvironmentSettings, TableEnvironment

env = TableEnvironment.create(EnvironmentSettings.in_streaming_mode())
env.execute_sql(
    "CREATE TABLE ticks (n BIGINT) WITH ('connector' = 'datagen', 'rows-per-second' = '1')"
)
env.execute_sql("CREATE TABLE drain (n BIGINT) WITH ('connector' = 'blackhole')")
env.execute_sql("INSERT INTO drain SELECT n FROM ticks")
"""

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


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


def _wait_s(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    if left is None:
        return ceiling
    return max(30.0, min(ceiling, left - 120.0))


def _code_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _JOB)
    return buf.getvalue()


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _status(kda, app: str) -> str:
    return kda.describe_application(ApplicationName=app)["ApplicationDetail"]["ApplicationStatus"]


def _wait_status(kda, app: str, want: str, budget_s: float, *, moving: tuple[str, ...]) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = _status(kda, app)
        if status == want:
            return
        if status not in moving:
            raise AssertionError(f"application reached {status!r} while waiting for {want!r}")
        if time.monotonic() >= deadline:
            raise AssertionError(f"application still {status!r} after {budget_s:.0f}s, not {want!r}")
        time.sleep(2)


def _delete_snapshot(kda, name: str) -> None:
    created = kda.describe_snapshot(SnapshotName=name)["SnapshotInfoDetails"][
        "SnapshotCreationTimestamp"]
    kda.delete_snapshot(SnapshotName=name, SnapshotCreationTimestamp=created)


def _capture(ctx, kda, app: str, base: str, budget_s: float, **extra) -> tuple[str, dict, dict]:
    """CreateSnapshot until one is READY: ``(name, CreateSnapshot answer, DescribeSnapshot)``.

    Until every task of the job runs, a capture fails as ApplicationStateCaptureFailed, which
    the failure itself says to retry.
    """
    deadline = time.monotonic() + budget_s
    for attempt in range(6):
        name = base if attempt == 0 else f"{base}-{attempt}"
        made = kda.create_snapshot(ApplicationName=app, SnapshotName=name, **extra)
        ctx.on_cleanup(_teardown(lambda n=name: _delete_snapshot(kda, n),
                                 "ResourceNotFoundException"))
        assert re.fullmatch(r"arn:aws[a-z-]*:kinesisanalytics:[a-z0-9-]+:\d{12}:snapshot/"
                            + re.escape(name), made["SnapshotArn"]), (
            f"CreateSnapshot returned ARN {made['SnapshotArn']!r}, not snapshot/<name>")
        while True:
            info = kda.describe_snapshot(SnapshotName=name)["SnapshotInfoDetails"]
            if info["SnapshotStatus"] != "CREATING" or time.monotonic() >= deadline:
                break
            time.sleep(2)
        if info["SnapshotStatus"] != "FAILED":
            assert info["SnapshotStatus"] == "READY", (
                f"the snapshot is still {info['SnapshotStatus']!r} after {budget_s:.0f}s")
            return name, made, info
        failure = kda.describe_snapshot_operation(
            SnapshotName=name, SnapshotOperationId=made["SnapshotOperationId"])[
            "SnapshotOperationInfoDetails"].get("SnapshotOperationFailureDetails", {})
        if failure.get("ErrorInfo") != _CAPTURE_NOT_READY:
            raise AssertionError(f"the snapshot failed as {failure!r}")
        if time.monotonic() >= deadline:
            break
        time.sleep(min(2 ** (attempt + 1), 32))
    raise AssertionError(f"no snapshot of the RUNNING application reached READY in {budget_s:.0f}s")


def _start(kda, app: str, budget_s: float) -> None:
    """Start the application and wait until its start operation has finished successfully."""
    op_id = kda.start_application(ApplicationName=app, RunConfiguration={
        "ApplicationRestoreConfiguration": {"ApplicationRestoreType": "SKIP_RESTORE_FROM_SNAPSHOT"},
    })["OperationId"]
    deadline = time.monotonic() + budget_s
    while True:
        op = kda.describe_application_operation(ApplicationName=app, OperationId=op_id)[
            "ApplicationOperationInfoDetails"]
        if op["OperationStatus"] != "IN_PROGRESS" or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert op["OperationStatus"] == "SUCCESSFUL", (
        f"the start ended {op['OperationStatus']!r}: {op.get('OperationFailureDetails')!r}")
    _wait_status(kda, app, "RUNNING", max(30.0, deadline - time.monotonic()), moving=("STARTING",))


def _stop_and_delete(kda, app: str, budget_s: float) -> None:
    """Force-stop (which takes no system snapshot), then delete and wait until it is gone."""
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


def _snapshot_names(kda, app: str) -> list[str]:
    names = []
    for page in kda.get_paginator("list_snapshots").paginate(SourceApplicationName=app):
        names += [s["SnapshotName"] for s in page["SnapshotInfoList"]]
    return names


def _delete_app_snapshots(kda, app: str) -> None:
    """Delete every enhanced snapshot the application produced, system ones included."""
    for page in kda.get_paginator("list_snapshots").paginate(SourceApplicationName=app):
        for snap in page["SnapshotInfoList"]:
            if snap["SnapshotStatus"] in ("READY", "FAILED"):
                kda.delete_snapshot(
                    SnapshotName=snap["SnapshotName"],
                    SnapshotCreationTimestamp=snap["SnapshotCreationTimestamp"],
                )


def _create_application(kda, budget_s: float, **kwargs) -> dict:
    """CreateApplication, retried only while the new role is not yet assumable."""
    deadline = time.monotonic() + budget_s
    for attempt in range(10):
        try:
            return kda.create_application(**kwargs)
        except ClientError as exc:
            message = exc.response["Error"]["Message"]
            if "assume the role" not in message or time.monotonic() >= deadline:
                raise
        time.sleep(min(2 ** attempt, 6))
    raise AssertionError("the execution role never became assumable")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A snapshot of a RUNNING app in enhanced mode becomes READY under its own ARN, describes its
    source application, lists under that application, and is gone from both reads once deleted.
    """
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    partition_arn = r"arn:aws[a-z-]*"

    bucket = ctx.unique_name("sim2real-esnap-code-").lower()
    app = ctx.unique_name("sim2real-esnap-app-")
    role = ctx.unique_name("sim2real-esnap-exec-")
    base = ctx.unique_name("sim2real-esnap-")
    description = "state before a code change"

    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="job.zip", Body=_code_zip())

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-code", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:GetObjectVersion"],
            "Resource": f"arn:{role_arn.split(':')[1]}:s3:::{bucket}/job.zip",
        }],
    }))

    created = _create_application(
        kda, 150.0,
        ApplicationName=app,
        RuntimeEnvironment=_RUNTIME,
        ServiceExecutionRole=role_arn,
        ApplicationConfiguration={
            "ApplicationCodeConfiguration": {
                "CodeContent": {"S3ContentLocation": {
                    "BucketARN": f"arn:{role_arn.split(':')[1]}:s3:::{bucket}",
                    "FileKey": "job.zip",
                }},
                "CodeContentType": "ZIPFILE",
            },
            "EnvironmentProperties": {"PropertyGroups": [{
                "PropertyGroupId": "kinesis.analytics.flink.run.options",
                "PropertyMap": {"python": "main.py"},
            }]},
            "FlinkApplicationConfiguration": {"ParallelismConfiguration": {
                "ConfigurationType": "CUSTOM", "Parallelism": 1, "ParallelismPerKPU": 1,
                "AutoScalingEnabled": False,
            }},
            "ApplicationSnapshotConfiguration": {
                "SnapshotsEnabled": True, "SnapshotMode": "ENHANCED_SNAPSHOTS"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ApplicationDetail"]
    ctx.on_cleanup(_teardown(lambda: _delete_app_snapshots(kda, app), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: _stop_and_delete(kda, app, _STOP_BUDGET_S),
                             "ResourceNotFoundException"))
    mode = created["ApplicationConfigurationDescription"][
        "ApplicationSnapshotConfigurationDescription"].get("SnapshotMode")
    assert mode == "ENHANCED_SNAPSHOTS", f"the application was created in snapshot mode {mode!r}"

    _start(kda, app, _wait_s(ctx, _START_BUDGET_S))

    snapshot, made, info = _capture(
        ctx, kda, app, base, _wait_s(ctx, _SNAPSHOT_BUDGET_S),
        SnapshotDescription=description, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    snapshot_arn = made["SnapshotArn"]
    assert re.fullmatch(
        rf"{partition_arn}:kinesisanalytics:{ctx.region}:{ctx.account}:snapshot/{re.escape(snapshot)}",
        snapshot_arn,
    ), f"CreateSnapshot returned an ARN of shape {snapshot_arn!r}, not snapshot/<name>"
    assert made["SnapshotStatus"] == "CREATING", f"CreateSnapshot answered {made['SnapshotStatus']!r}"
    assert made["SnapshotOperationStatus"] == "IN_PROGRESS", (
        f"CreateSnapshot's operation answered {made['SnapshotOperationStatus']!r}")
    assert re.fullmatch(r"\S{1,64}", made["SnapshotOperationId"]), (
        f"SnapshotOperationId {made['SnapshotOperationId']!r} is not a 1-64 character id")
    assert info["SnapshotName"] == snapshot, f"DescribeSnapshot named {info['SnapshotName']!r}"
    assert info["SnapshotArn"] == snapshot_arn, "DescribeSnapshot returned a different ARN"
    assert info.get("SnapshotDescription") == description, (
        f"description read back as {info.get('SnapshotDescription')!r}")
    assert info["SnapshotInitiator"] == "USER", f"initiator {info['SnapshotInitiator']!r}"
    assert info["SnapshotInitiatorOperation"] == "CreateSnapshot", (
        f"initiator operation {info['SnapshotInitiatorOperation']!r}")
    assert info.get("RuntimeEnvironment") == _RUNTIME, (
        f"snapshot runtime {info.get('RuntimeEnvironment')!r}, the application runs {_RUNTIME!r}")
    assert info["SnapshotFormat"] == "CANONICAL", f"snapshot format {info['SnapshotFormat']!r}"
    assert info["SnapshotSizeInBytes"] > 0, (
        f"a READY snapshot reports {info['SnapshotSizeInBytes']!r} bytes")
    source = info["SnapshotSourceDescription"].get("SourceApplicationDescription", {})
    assert source.get("ApplicationName") == app, (
        f"the snapshot's source application is {source.get('ApplicationName')!r}")
    assert source.get("ApplicationVersionId") == created["ApplicationVersionId"], (
        f"source version {source.get('ApplicationVersionId')!r}, the application is at "
        f"{created['ApplicationVersionId']!r}")
    assert source.get("ApplicationCreationTimestamp") == created["CreateTimestamp"], (
        "the source application's creation timestamp differs from CreateApplication's")

    listed = _snapshot_names(kda, app)
    assert snapshot in listed, f"ListSnapshots for the application omits the snapshot: {listed!r}"

    gone = kda.delete_snapshot(
        SnapshotName=snapshot, SnapshotCreationTimestamp=info["SnapshotCreationTimestamp"])
    assert gone["SnapshotArn"] == snapshot_arn, "DeleteSnapshot answered for a different ARN"
    assert gone["SnapshotStatus"] == "DELETING", f"DeleteSnapshot answered {gone['SnapshotStatus']!r}"
    assert gone["SnapshotOperationStatus"] == "IN_PROGRESS", (
        f"DeleteSnapshot's operation answered {gone['SnapshotOperationStatus']!r}")

    deadline = time.monotonic() + _wait_s(ctx, _SNAPSHOT_BUDGET_S)
    while True:
        try:
            state = kda.describe_snapshot(SnapshotName=snapshot)["SnapshotInfoDetails"][
                "SnapshotStatus"]
        except ClientError as exc:
            error = exc.response["Error"]
            break
        if state != "DELETING" or time.monotonic() >= deadline:
            raise AssertionError(f"the deleted snapshot still describes as {state!r}")
        time.sleep(2)
    assert error["Code"] == "ResourceNotFoundException", (
        f"DescribeSnapshot of the deleted snapshot answered {error['Code']!r}, not not-found")
    assert f"'{snapshot}'" in error["Message"], "the not-found message does not name the snapshot"
    masked = error["Message"].replace(snapshot, "<snapshot>").replace(ctx.account, "<account>")
    assert masked == "Snapshot '<snapshot>' does not exist for account '<account>'", (
        f"not-found message template read {masked!r}")
    listed = _snapshot_names(kda, app)
    assert snapshot not in listed, f"ListSnapshots still lists the deleted snapshot: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
