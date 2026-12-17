"""enhanced-snapshot-export-writes-a-savepoint-under-the-exported-prefix."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enhanced-snapshot-export-writes-a-savepoint-under-the-exported-prefix"
GROUP = "enhanced-snapshots"
SERVICES = ["kinesisanalyticsv2"]

_RUNTIME = "FLINK-1_20"
_START_BUDGET_S = 900.0
_SNAPSHOT_BUDGET_S = 420.0
_EXPORT_BUDGET_S = 600.0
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
    """Exporting a READY enhanced snapshot writes its savepoint, _metadata included, under the
    ExportedPrefix the finished operation reports, and leaves the snapshot READY.
    """
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-esnapx-").lower()
    app = ctx.unique_name("sim2real-esnapx-app-")
    exec_role = ctx.unique_name("sim2real-esnapx-exec-")
    export_role = ctx.unique_name("sim2real-esnapx-out-")
    base = ctx.unique_name("sim2real-esnapx-")
    prefix = "exports/state/"

    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="code/job.zip", Body=_code_zip())

    exec_arn = iam.create_role(
        RoleName=exec_role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, exec_role), "NoSuchEntity"))
    partition = exec_arn.split(":")[1]
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    snapshot_arns = f"arn:{partition}:kinesisanalytics:{ctx.region}:{ctx.account}:snapshot/{base}*"
    iam.put_role_policy(RoleName=exec_role, PolicyName="code", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                       "Resource": f"{bucket_arn}/code/job.zip"}],
    }))

    # The export role trusts the service only for this account and this check's snapshots.
    out_arn = iam.create_role(
        RoleName=export_role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                              "ArnLike": {"aws:SourceArn": snapshot_arns}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, export_role), "NoSuchEntity"))
    own = {"StringEquals": {"aws:ResourceAccount": ctx.account}}
    iam.put_role_policy(RoleName=export_role, PolicyName="write-export", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Condition": own, "Resource": f"{bucket_arn}/{prefix}*",
             "Action": ["s3:PutObject", "s3:GetObject", "s3:AbortMultipartUpload",
                        "s3:ListMultipartUploadParts"]},
            {"Effect": "Allow", "Condition": own, "Resource": bucket_arn,
             "Action": ["s3:ListBucketMultipartUploads", "s3:ListBucket", "s3:GetBucketLocation"]},
        ],
    }))

    _create_application(
        kda, 150.0,
        ApplicationName=app,
        RuntimeEnvironment=_RUNTIME,
        ServiceExecutionRole=exec_arn,
        ApplicationConfiguration={
            "ApplicationCodeConfiguration": {
                "CodeContent": {"S3ContentLocation": {"BucketARN": bucket_arn,
                                                      "FileKey": "code/job.zip"}},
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
    )
    ctx.on_cleanup(_teardown(lambda: _delete_app_snapshots(kda, app), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: _stop_and_delete(kda, app, _STOP_BUDGET_S),
                             "ResourceNotFoundException"))

    _start(kda, app, _wait_s(ctx, _START_BUDGET_S))
    snapshot, made, _ = _capture(ctx, kda, app, base, _wait_s(ctx, _SNAPSHOT_BUDGET_S),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])

    exported = kda.export_snapshot(SnapshotName=snapshot, ExportDestinationConfiguration={
        "DestinationType": "S3",
        "ExportRoleArn": out_arn,
        "DestinationEncryptionConfiguration": {"KeyType": "AWS_OWNED_KEY"},
        "DestinationS3PrefixLocation": {"BucketARN": bucket_arn, "KeyPrefix": prefix},
    })
    op_id = exported["SnapshotOperationId"]
    assert re.fullmatch(r"\S{1,64}", op_id), f"SnapshotOperationId {op_id!r} is not a 1-64 char id"
    assert exported["SnapshotOperationStatus"] == "IN_PROGRESS", (
        f"ExportSnapshot answered {exported['SnapshotOperationStatus']!r}")

    deadline = time.monotonic() + _wait_s(ctx, _EXPORT_BUDGET_S)
    while True:
        op = kda.describe_snapshot_operation(SnapshotName=snapshot, SnapshotOperationId=op_id)[
            "SnapshotOperationInfoDetails"]
        if op["SnapshotOperationStatus"] != "IN_PROGRESS" or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert op["SnapshotOperationStatus"] == "SUCCESSFUL", (
        f"the export ended {op['SnapshotOperationStatus']!r}: {op.get('SnapshotOperationFailureDetails')!r}")
    assert op["SnapshotOperation"] == "ExportSnapshot", f"operation is {op['SnapshotOperation']!r}"
    assert op["SnapshotOperationId"] == op_id, "DescribeSnapshotOperation answered another operation"
    assert op["SnapshotArn"] == made["SnapshotArn"], "the operation names a different snapshot"
    key_type = op.get("DestinationEncryptionConfigurationDescription", {}).get("KeyType")
    assert key_type == "AWS_OWNED_KEY", f"destination encryption reads back as {key_type!r}"
    where = op["SnapshotDestinationLocationDescription"]
    assert where["LocationType"] == "S3", f"destination type {where['LocationType']!r}"
    s3_loc = where["S3PrefixLocation"]
    assert s3_loc["BucketARN"] == bucket_arn, f"destination bucket {s3_loc['BucketARN']!r}"
    assert s3_loc["KeyPrefix"] == prefix, f"destination prefix {s3_loc['KeyPrefix']!r}"
    exported_prefix = s3_loc["ExportedPrefix"]
    assert exported_prefix.startswith(prefix + op_id), (
        f"ExportedPrefix {exported_prefix!r} does not start with the prefix and operation id")

    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=exported_prefix) for o in page.get("Contents", [])]
    metadata = [k for k in keys if k.rsplit("/", 1)[-1] == "_metadata"]
    assert len(metadata) == 1, f"objects under the exported prefix carry no single _metadata: {keys!r}"
    assert s3.head_object(Bucket=bucket, Key=metadata[0])["ContentLength"] > 0, (
        "the exported _metadata object is empty")

    after = kda.describe_snapshot(SnapshotName=snapshot)["SnapshotInfoDetails"]["SnapshotStatus"]
    assert after == "READY", f"the snapshot is {after!r} after its export, not READY"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
