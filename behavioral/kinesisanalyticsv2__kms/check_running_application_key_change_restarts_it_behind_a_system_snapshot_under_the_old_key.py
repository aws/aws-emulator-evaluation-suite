"""running-application-key-change-restarts-it-behind-a-system-snapshot-under-the-old-key."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "running-application-key-change-restarts-it-behind-a-system-snapshot-under-the-old-key"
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
_UPDATE_WAIT_S = 900.0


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

def _key_policy(partition: str, account: str, app_arn: str) -> str:
    """The account administers the key; the Flink service uses it for this application's state."""
    flink = ["kinesisanalytics.amazonaws.com", "infrastructure.kinesisanalytics.amazonaws.com"]
    scoped = {"kms:EncryptionContext:aws:kinesisanalytics:arn": app_arn}
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountAdministers", "Effect": "Allow",
         "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "FlinkDescribes", "Effect": "Allow", "Principal": {"Service": flink},
         "Action": "kms:DescribeKey", "Resource": "*",
         "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        {"Sid": "FlinkUsesForState", "Effect": "Allow", "Principal": {"Service": flink},
         "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:GenerateDataKeyWithoutPlaintext"],
         "Resource": "*", "Condition": {"StringEquals": scoped}},
        {"Sid": "FlinkGrantsForRunningState", "Effect": "Allow",
         "Principal": {"Service": "infrastructure.kinesisanalytics.amazonaws.com"},
         "Action": "kms:CreateGrant", "Resource": "*",
         "Condition": {"StringEquals": {**scoped, "kms:GrantConstraintType": "EncryptionContextSubset"},
                       "ForAllValues:StringEquals": {"kms:GrantOperations": "Decrypt"}}},
    ]})


def _new_key(ctx, kms, partition: str, app_arn: str) -> str:
    key = kms.create_key(
        Description=f"sim2real {CHECK}",
        Policy=_key_policy(partition, ctx.account, app_arn),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k))
    assert re.fullmatch(
        rf"arn:{partition}:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}", key["Arn"]
    ), f"CreateKey returned ARN {key['Arn']!r}"
    return key["Arn"]


def _operation_done(kda, app: str, op_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        op = kda.describe_application_operation(ApplicationName=app, OperationId=op_id)[
            "ApplicationOperationInfoDetails"]
        if op["OperationStatus"] != "IN_PROGRESS" or time.monotonic() >= deadline:
            return op
        time.sleep(2)


def _encryption(kda, app: str) -> dict:
    return kda.describe_application(ApplicationName=app)["ApplicationDetail"][
        "ApplicationConfigurationDescription"]["ApplicationEncryptionConfigurationDescription"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a running application's customer managed key restarts it through a system snapshot
    that keeps the old key, and a snapshot taken after the restart is encrypted under the new key.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/manage-cmk-api.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    app = ctx.unique_name("sim2real-xsvc-cmkrot-")
    stem = ctx.unique_name("sim2real-xsvc-cmkrot-")
    bucket = ctx.unique_name("sim2real-xsvc-cmkrot-").lower()
    run_role = ctx.unique_name("sim2real-xsvc-cmkrot-run-")
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    app_arn = f"arn:{partition}:kinesisanalytics:{ctx.region}:{ctx.account}:application/{app}"

    first_key = _new_key(ctx, kms, partition, app_arn)
    second_key = _new_key(ctx, kms, partition, app_arn)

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

    made = _make_application(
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
    assert made["ApplicationARN"] == app_arn, f"application ARN {made['ApplicationARN']!r}"

    on_first = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=made["ApplicationVersionId"],
        ApplicationConfigurationUpdate={"ApplicationEncryptionConfigurationUpdate": {
            "KeyTypeUpdate": "CUSTOMER_MANAGED_KEY", "KeyIdUpdate": first_key}},
    )["ApplicationDetail"]["ApplicationVersionId"]
    _run_application(kda, app, _budget(ctx, _START_WAIT_S))

    changed = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=on_first,
        ApplicationConfigurationUpdate={"ApplicationEncryptionConfigurationUpdate": {
            "KeyTypeUpdate": "CUSTOMER_MANAGED_KEY", "KeyIdUpdate": second_key}},
    )
    on_second = changed["ApplicationDetail"]["ApplicationVersionId"]
    assert on_second == on_first + 1, f"the key change minted version {on_second}, not {on_first + 1}"
    op_id = changed["OperationId"]
    op = _operation_done(kda, app, op_id, _budget(ctx, _UPDATE_WAIT_S))
    assert op["OperationStatus"] == "SUCCESSFUL", (
        f"the key change ended {op['OperationStatus']!r}: {op.get('OperationFailureDetails')!r}")
    assert op["Operation"] == "UpdateApplication", f"the operation reads {op['Operation']!r}"
    deadline = time.monotonic() + _budget(ctx, _START_WAIT_S)
    while (status := _app_status(kda, app)) != "RUNNING" and time.monotonic() < deadline:
        time.sleep(2)
    assert status == "RUNNING", f"after the key change the application reads {status!r}"
    assert _encryption(kda, app) == {"KeyType": "CUSTOMER_MANAGED_KEY", "KeyId": second_key}, (
        f"after the key change the application reads {_encryption(kda, app)!r}")

    system = [s for page in kda.get_paginator("list_snapshots").paginate(
        SourceApplicationName=app) for s in page["SnapshotInfoList"]
        if s.get("SnapshotInitiator") == "SYSTEM"]
    assert [(s.get("SnapshotInitiatorOperation"), s["SnapshotStatus"]) for s in system] == [
        ("SystemCreateSnapshot", "READY")], f"system snapshots after the key change: {system!r}"
    taken_name = system[0]["SnapshotName"]
    captured = [o for page in kda.get_paginator("list_snapshot_operations").paginate(
        SnapshotName=taken_name) for o in page["SnapshotOperationInfoList"]]
    assert len(captured) == 1, f"the system snapshot lists {len(captured)} operations: {captured!r}"
    capture = kda.describe_snapshot_operation(
        SnapshotName=taken_name, SnapshotOperationId=captured[0]["SnapshotOperationId"],
    )["SnapshotOperationInfoDetails"]
    assert capture.get("ApplicationOperationDescription") == {
        "ApplicationOperationId": op_id, "ApplicationName": app}, (
        f"the system snapshot was taken for {capture.get('ApplicationOperationDescription')!r}, "
        "not for the key change")
    taken = kda.describe_snapshot(SnapshotName=taken_name)["SnapshotInfoDetails"]
    assert taken["SnapshotEncryptionConfigurationDescription"] == {
        "KeyType": "CUSTOMER_MANAGED_KEY", "KeyId": first_key}, (
        f"the restart's system snapshot reads {taken['SnapshotEncryptionConfigurationDescription']!r}")

    later = _ready_snapshot(ctx, kda, app, stem, _budget(ctx, _CAPTURE_WAIT_S))
    fresh = kda.describe_snapshot(SnapshotName=later)["SnapshotInfoDetails"]
    assert fresh["SnapshotEncryptionConfigurationDescription"] == {
        "KeyType": "CUSTOMER_MANAGED_KEY", "KeyId": second_key}, (
        f"a snapshot after the key change reads {fresh['SnapshotEncryptionConfigurationDescription']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
