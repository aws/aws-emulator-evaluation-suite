"""snapshot-export-under-a-customer-managed-key-encrypts-every-exported-object."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-export-under-a-customer-managed-key-encrypts-every-exported-object"
GROUP = "encryption-at-rest"
SERVICES = ["kinesisanalyticsv2", "kms"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
# A PyFlink job on bundled connectors only: a counter source written to a sink that drops rows.
_PROGRAM = """\
from pyflink.table import EnvironmentSettings, TableEnvironment

t_env = TableEnvironment.create(EnvironmentSettings.in_streaming_mode())
t_env.execute_sql("CREATE TABLE src (v BIGINT) WITH ('connector'='datagen','rows-per-second'='2')")
t_env.execute_sql("CREATE TABLE sink (v BIGINT) WITH ('connector'='blackhole')")
t_env.execute_sql("INSERT INTO sink SELECT v FROM src")
"""
# What a capture reports while the job's tasks are still being scheduled; it says to retry.
_NOT_CAPTURABLE_YET = (
    "ApplicationStateCaptureFailed",
    "The application state could not be captured. If logging is enabled, check the "
    "application's CloudWatch logs for details, then retry.",
)
_START_WAIT_S = 900.0
_CAPTURE_WAIT_S = 420.0
_EXPORT_WAIT_S = 600.0


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, want_s: float) -> float:
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(30.0, min(want_s, left - 150.0))


def _program_zip() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("job.py", _PROGRAM)
    return out.getvalue()


def _schedule_key_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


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


def _app_status(kda, app: str) -> str:
    return kda.describe_application(ApplicationName=app)["ApplicationDetail"]["ApplicationStatus"]


def _retire_application(kda, app: str, budget_s: float = 480.0) -> None:
    """Force-stop a running application (no system snapshot), delete it and wait until it is gone."""
    deadline = time.monotonic() + budget_s
    while True:
        detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
        if detail["ApplicationStatus"] == "READY":
            kda.delete_application(ApplicationName=app, CreateTimestamp=detail["CreateTimestamp"])
            break
        if detail["ApplicationStatus"] == "RUNNING":
            kda.stop_application(ApplicationName=app, Force=True)
        if time.monotonic() >= deadline:
            raise AssertionError(f"application still {detail['ApplicationStatus']!r} at its delete")
        time.sleep(2)
    while True:
        try:
            _app_status(kda, app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"application still describes {budget_s:.0f}s after its delete")
        time.sleep(2)


def _gone(kda, name: str, budget_s: float = 180.0) -> None:
    """Wait until snapshot ``name`` no longer describes, so its key is retired only after it."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            kda.describe_snapshot(SnapshotName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"snapshot {name!r} still describes {budget_s:.0f}s after its delete")
        time.sleep(2)


def _drop_snapshots_of(kda, app: str) -> None:
    """Delete every enhanced snapshot the application made, its system snapshots included."""
    names = []
    for page in kda.get_paginator("list_snapshots").paginate(SourceApplicationName=app):
        for snap in page["SnapshotInfoList"]:
            kda.delete_snapshot(SnapshotName=snap["SnapshotName"],
                                SnapshotCreationTimestamp=snap["SnapshotCreationTimestamp"])
            names.append(snap["SnapshotName"])
    for name in names:
        _gone(kda, name)


def _drop_snapshot(kda, name: str) -> None:
    info = kda.describe_snapshot(SnapshotName=name)["SnapshotInfoDetails"]
    kda.delete_snapshot(SnapshotName=name,
                        SnapshotCreationTimestamp=info["SnapshotCreationTimestamp"])
    _gone(kda, name)


def _make_application(kda, **request) -> dict:
    """CreateApplication, retried only while the execution role cannot be assumed yet."""
    for attempt in range(10):
        try:
            return kda.create_application(**request)["ApplicationDetail"]
        except ClientError as exc:
            if "assume the role" not in exc.response["Error"]["Message"] or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the execution role never became assumable")


def _run_application(kda, app: str, budget_s: float) -> None:
    operation = kda.start_application(ApplicationName=app, RunConfiguration={
        "ApplicationRestoreConfiguration": {"ApplicationRestoreType": "SKIP_RESTORE_FROM_SNAPSHOT"},
    })["OperationId"]
    deadline = time.monotonic() + budget_s
    while True:
        op = kda.describe_application_operation(ApplicationName=app, OperationId=operation)[
            "ApplicationOperationInfoDetails"]
        if op["OperationStatus"] != "IN_PROGRESS" or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert op["OperationStatus"] == "SUCCESSFUL", (
        f"StartApplication ended {op['OperationStatus']!r}: {op.get('OperationFailureDetails')!r}")
    while (status := _app_status(kda, app)) == "STARTING" and time.monotonic() < deadline:
        time.sleep(2)
    assert status == "RUNNING", f"the started application reads {status!r}, not RUNNING"


def _ready_snapshot(ctx, kda, app: str, stem: str, budget_s: float) -> str:
    """A READY enhanced snapshot of the running application, retrying a capture taken too early."""
    deadline = time.monotonic() + budget_s
    for attempt in range(6):
        name = f"{stem}-{attempt}"
        made = kda.create_snapshot(ApplicationName=app, SnapshotName=name, Tags=_TAG)
        ctx.on_cleanup(_teardown(lambda n=name: _drop_snapshot(kda, n),
                                 "ResourceNotFoundException"))
        while True:
            status = kda.describe_snapshot(SnapshotName=name)["SnapshotInfoDetails"]["SnapshotStatus"]
            if status != "CREATING" or time.monotonic() >= deadline:
                break
            time.sleep(2)
        if status == "READY":
            return name
        assert status == "FAILED", f"snapshot {name!r} still {status!r} after {budget_s:.0f}s"
        failure = kda.describe_snapshot_operation(
            SnapshotName=name, SnapshotOperationId=made["SnapshotOperationId"],
        )["SnapshotOperationInfoDetails"].get("SnapshotOperationFailureDetails", {})
        info = failure.get("ErrorInfo", {})
        got = (info.get("ErrorCode"), info.get("ErrorString"))
        assert got == _NOT_CAPTURABLE_YET and time.monotonic() < deadline, (
            f"the capture failed as {failure!r}")
        time.sleep(min(4 * (attempt + 1), 20))
    raise AssertionError(f"no capture of the running application became READY in {budget_s:.0f}s")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ExportSnapshot with a customer managed key writes the savepoint under the reported
    ExportedPrefix with every object SSE-KMS under that key, and the operation reads the key back.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/security-iam-snapshots.html
    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/manage-cmk-api.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    app = ctx.unique_name("sim2real-xsvc-cmkexp-")
    stem = ctx.unique_name("sim2real-xsvc-cmkexp-")
    bucket = ctx.unique_name("sim2real-xsvc-cmkexp-").lower()
    run_role = ctx.unique_name("sim2real-xsvc-cmkexp-run-")
    export_role = ctx.unique_name("sim2real-xsvc-cmkexp-out-")
    prefix = "savepoints/out/"
    bucket_arn = f"arn:{partition}:s3:::{bucket}"

    # The destination key is used by the export role through Amazon S3, so IAM grants its use.
    key = kms.create_key(
        Description=f"sim2real {CHECK}",
        Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Sid": "AccountAdministers", "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "kms:*", "Resource": "*"}]}),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k))
    assert re.fullmatch(
        rf"arn:{partition}:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}", key_arn
    ), f"CreateKey returned ARN {key_arn!r}"

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    s3.put_object(Bucket=bucket, Key="program/job.zip", Body=_program_zip())

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    run_arn = iam.create_role(RoleName=run_role, AssumeRolePolicyDocument=json.dumps(trust),
                              Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, run_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=run_role, PolicyName="read-program", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                       "Resource": f"{bucket_arn}/program/job.zip"}]}))

    out_arn = iam.create_role(RoleName=export_role, AssumeRolePolicyDocument=json.dumps(trust),
                              Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, export_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=export_role, PolicyName="export", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": f"{bucket_arn}/{prefix}*",
             "Action": ["s3:PutObject", "s3:GetObject", "s3:AbortMultipartUpload",
                        "s3:ListMultipartUploadParts"]},
            {"Effect": "Allow", "Resource": bucket_arn,
             "Action": ["s3:ListBucket", "s3:GetBucketLocation", "s3:ListBucketMultipartUploads"]},
            {"Effect": "Allow", "Resource": key_arn,
             "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"]},
        ]}))

    _make_application(
        kda,
        ApplicationName=app,
        RuntimeEnvironment="FLINK-1_20",
        ServiceExecutionRole=run_arn,
        ApplicationConfiguration={
            "ApplicationCodeConfiguration": {
                "CodeContentType": "ZIPFILE",
                "CodeContent": {"S3ContentLocation": {"BucketARN": bucket_arn,
                                                      "FileKey": "program/job.zip"}},
            },
            "EnvironmentProperties": {"PropertyGroups": [{
                "PropertyGroupId": "kinesis.analytics.flink.run.options",
                "PropertyMap": {"python": "job.py"}}]},
            "FlinkApplicationConfiguration": {"ParallelismConfiguration": {
                "ConfigurationType": "CUSTOM", "Parallelism": 1, "ParallelismPerKPU": 1,
                "AutoScalingEnabled": False}},
            "ApplicationSnapshotConfiguration": {"SnapshotsEnabled": True,
                                                 "SnapshotMode": "ENHANCED_SNAPSHOTS"},
        },
        Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(lambda: _drop_snapshots_of(kda, app), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: _retire_application(kda, app), "ResourceNotFoundException"))

    _run_application(kda, app, _budget(ctx, _START_WAIT_S))
    snapshot = _ready_snapshot(ctx, kda, app, stem, _budget(ctx, _CAPTURE_WAIT_S))

    destination_key = {"KeyType": "CUSTOMER_MANAGED_KEY", "KeyId": key_arn}
    started = kda.export_snapshot(SnapshotName=snapshot, ExportDestinationConfiguration={
        "DestinationType": "S3",
        "ExportRoleArn": out_arn,
        "DestinationEncryptionConfiguration": destination_key,
        "DestinationS3PrefixLocation": {"BucketARN": bucket_arn, "KeyPrefix": prefix},
    })
    op_id = started["SnapshotOperationId"]
    assert 1 <= len(op_id) <= 64, f"ExportSnapshot returned operation id {op_id!r}"

    deadline = time.monotonic() + _budget(ctx, _EXPORT_WAIT_S)
    while True:
        op = kda.describe_snapshot_operation(SnapshotName=snapshot, SnapshotOperationId=op_id)[
            "SnapshotOperationInfoDetails"]
        if op["SnapshotOperationStatus"] != "IN_PROGRESS" or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert op["SnapshotOperationStatus"] == "SUCCESSFUL", (
        f"the export ended {op['SnapshotOperationStatus']!r}: "
        f"{op.get('SnapshotOperationFailureDetails')!r}")
    assert op["DestinationEncryptionConfigurationDescription"] == destination_key, (
        f"the export reads destination encryption "
        f"{op['DestinationEncryptionConfigurationDescription']!r}")
    location = op["SnapshotDestinationLocationDescription"]["S3PrefixLocation"]
    exported = location["ExportedPrefix"]
    assert (location["BucketARN"], location["KeyPrefix"]) == (bucket_arn, prefix), (
        f"the export reads destination {location!r}")
    assert exported.startswith(prefix) and len(exported) > len(prefix), (
        f"ExportedPrefix {exported!r} is not a folder under {prefix!r}")

    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=exported) for o in page.get("Contents", [])]
    assert any(k.rsplit("/", 1)[-1] == "_metadata" for k in keys), (
        f"no _metadata object under the exported prefix: {keys!r}")
    encryption = {}
    for k in keys:
        head = s3.head_object(Bucket=bucket, Key=k)
        encryption[k] = (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId"))
    wrong = {k: v for k, v in encryption.items() if v != ("aws:kms", key_arn)}
    assert not wrong, f"{len(wrong)} of {len(keys)} exported objects are not under the key: {wrong!r}"

    meta = next(k for k in keys if k.rsplit("/", 1)[-1] == "_metadata")
    body = s3.get_object(Bucket=bucket, Key=meta)["Body"].read()
    assert len(body) > 0, "the exported _metadata object reads back empty through its key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
