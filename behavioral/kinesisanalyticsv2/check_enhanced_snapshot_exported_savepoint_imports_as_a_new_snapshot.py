"""enhanced-snapshot-exported-savepoint-imports-as-a-new-snapshot."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enhanced-snapshot-exported-savepoint-imports-as-a-new-snapshot"
GROUP = "enhanced-snapshots"
SERVICES = ["kinesisanalyticsv2"]

# The longest single wait: an application start, a snapshot, an export or an import.
_STEP_BUDGET_S = 900.0
_TAG = [{"Key": "sim2real", "Value": "enhanced-snapshot-round-trip"}]
_EXPORT_PREFIX = "exports/"
# The state-capture failure the service answers with "retry".
_RETRY_CAPTURE = (
    "ApplicationStateCaptureFailed",
    "The application state could not be captured. If logging is enabled, check the"
    " application's CloudWatch logs for details, then retry.",
)

# A job with built-in connectors only: generated rows into a discarding sink.
_JOB = """\
from pyflink.table import EnvironmentSettings, TableEnvironment

env = TableEnvironment.create(EnvironmentSettings.in_streaming_mode())
env.execute_sql(
    "CREATE TABLE ticks (n BIGINT) WITH ('connector' = 'datagen', 'rows-per-second' = '1')"
)
env.execute_sql("CREATE TABLE drain (n BIGINT) WITH ('connector' = 'blackhole')")
env.execute_sql("INSERT INTO drain SELECT n FROM ticks")
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, floor: float = 60.0) -> float:
    left = ctx.time_left()
    if left is None:
        return _STEP_BUDGET_S
    return max(floor, min(_STEP_BUDGET_S, left - 120.0))


def _poll(read, done, what: str, budget_s: float):
    """Re-read until ``done(value)`` holds; raise naming the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _role(iam, name: str, trust_condition: dict | None, policy: dict) -> str:
    stmt = {
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }
    if trust_condition:
        stmt["Condition"] = trust_condition
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [stmt]}),
        Tags=_TAG,
    )["Role"]["Arn"]
    iam.put_role_policy(RoleName=name, PolicyName="access", PolicyDocument=json.dumps(policy))
    return arn


def _job_errors(logs, group: str) -> list[str]:
    """The job's latest warnings and errors, quoted when a state capture fails."""
    events = logs.get_log_events(
        logGroupName=group, logStreamName="job", startFromHead=False, limit=300
    )["events"]
    lines = []
    for e in events:
        try:
            entry = json.loads(e["message"])
        except ValueError:
            continue
        text = str(entry.get("message", ""))
        if entry.get("messageType") in ("ERROR", "WARN") or "switched from" in text:
            lines.append(f"{entry.get('messageType')}: {text[:300]}")
    return lines[-15:]


def _wait_capture(kda, snapshot: str, op_id: str, budget_s: float) -> dict:
    return _poll(
        lambda: kda.describe_snapshot_operation(SnapshotName=snapshot, SnapshotOperationId=op_id)[
            "SnapshotOperationInfoDetails"
        ],
        lambda d: d["SnapshotOperationStatus"] != "IN_PROGRESS",
        f"operation {op_id!r} on {snapshot!r} finishing",
        budget_s,
    )


def _wait_operation(kda, snapshot: str, op_id: str, budget_s: float) -> dict:
    detail = _wait_capture(kda, snapshot, op_id, budget_s)
    assert detail["SnapshotOperationStatus"] == "SUCCESSFUL", (
        f"operation on {snapshot!r} ended {detail['SnapshotOperationStatus']!r}: "
        f"{detail.get('SnapshotOperationFailureDetails')!r}"
    )
    return detail


def _delete_snapshot(kda, name: str, budget_s: float) -> None:
    """Wait out the snapshot's own work, delete it, and wait until it no longer describes."""

    def settled():
        info = kda.describe_snapshot(SnapshotName=name)["SnapshotInfoDetails"]
        busy = kda.list_snapshot_operations(
            SnapshotName=name, SnapshotOperationStatus="IN_PROGRESS"
        )["SnapshotOperationInfoList"]
        return info, busy

    info, _ = _poll(
        settled,
        lambda v: v[0]["SnapshotStatus"] not in ("CREATING", "DELETING") and not v[1],
        f"snapshot {name!r} settling",
        budget_s,
    )
    kda.delete_snapshot(SnapshotName=name, SnapshotCreationTimestamp=info["SnapshotCreationTimestamp"])

    def gone():
        try:
            kda.describe_snapshot(SnapshotName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(gone, bool, f"snapshot {name!r} being deleted", budget_s)


def _delete_app_snapshots(kda, app: str, budget_s: float) -> None:
    """Delete every enhanced snapshot the application produced, its system snapshots included."""
    names = [
        s["SnapshotName"]
        for page in kda.get_paginator("list_snapshots").paginate(SourceApplicationName=app)
        for s in page["SnapshotInfoList"]
    ]
    for name in names:
        _teardown(lambda n=name: _delete_snapshot(kda, n, budget_s), "ResourceNotFoundException")()


def _delete_app(kda, app: str, budget_s: float) -> None:
    """Force-stop the application if it runs, then delete it and wait until it is gone."""
    detail = _poll(
        lambda: kda.describe_application(ApplicationName=app)["ApplicationDetail"],
        lambda d: d["ApplicationStatus"] in ("READY", "RUNNING"),
        f"application {app!r} settling",
        budget_s,
    )
    if detail["ApplicationStatus"] == "RUNNING":
        kda.stop_application(ApplicationName=app, Force=True)
        detail = _poll(
            lambda: kda.describe_application(ApplicationName=app)["ApplicationDetail"],
            lambda d: d["ApplicationStatus"] == "READY",
            f"application {app!r} stopping",
            budget_s,
        )
    kda.delete_application(ApplicationName=app, CreateTimestamp=detail["CreateTimestamp"])

    def gone():
        try:
            kda.describe_application(ApplicationName=app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(gone, bool, f"application {app!r} being deleted", budget_s)


def _create_app(kda, app: str, role_arn: str, bucket: str, log_stream_arn: str) -> None:
    request = dict(
        ApplicationName=app,
        CloudWatchLoggingOptions=[{"LogStreamARN": log_stream_arn}],
        RuntimeEnvironment="FLINK-1_20",
        ServiceExecutionRole=role_arn,
        ApplicationConfiguration={
            "ApplicationCodeConfiguration": {
                "CodeContent": {
                    "S3ContentLocation": {
                        "BucketARN": f"arn:aws:s3:::{bucket}",
                        "FileKey": "code/job.zip",
                    }
                },
                "CodeContentType": "ZIPFILE",
            },
            "EnvironmentProperties": {
                "PropertyGroups": [
                    {
                        "PropertyGroupId": "kinesis.analytics.flink.run.options",
                        "PropertyMap": {"python": "job.py"},
                    }
                ]
            },
            "FlinkApplicationConfiguration": {
                "ParallelismConfiguration": {
                    "ConfigurationType": "CUSTOM",
                    "Parallelism": 1,
                    "ParallelismPerKPU": 1,
                    "AutoScalingEnabled": False,
                }
            },
            "ApplicationSnapshotConfiguration": {
                "SnapshotsEnabled": True,
                "SnapshotMode": "ENHANCED_SNAPSHOTS",
            },
        },
        Tags=_TAG,
    )
    # A role created moments ago may not be assumable yet: retry only that refusal, a few times.
    for attempt in range(8):
        try:
            kda.create_application(**request)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "assume" not in err.get("Message", ""):
                raise
            if attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _names(kda, **filters) -> set[str]:
    return {
        s["SnapshotName"]
        for page in kda.get_paginator("list_snapshots").paginate(**filters)
        for s in page["SnapshotInfoList"]
    }


def _operations(kda, snapshot: str, **filters) -> dict[str, str]:
    return {
        o["SnapshotOperationId"]: o["SnapshotOperation"]
        for page in kda.get_paginator("list_snapshot_operations").paginate(
            SnapshotName=snapshot, **filters
        )
        for o in page["SnapshotOperationInfoList"]
    }


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An enhanced snapshot exported to S3 imports back as a new READY snapshot with no source app,
    and each snapshot's operations list and describe as the calls that made them.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/snapshots-import-export.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    account, region = ctx.account, ctx.region

    bucket = ctx.unique_name("sim2real-behav-kdasnap-")
    app = ctx.unique_name("sim2real-behav-kdasnap-app-")
    source_base = ctx.unique_name("sim2real-behav-kdasnap-src-")
    imported = ctx.unique_name("sim2real-behav-kdasnap-imp-")
    app_role = ctx.unique_name("sim2real-behav-kdasnap-run-")
    transfer_role = ctx.unique_name("sim2real-behav-kdasnap-xfer-")
    log_group = ctx.unique_name("sim2real-behav-kdasnap-logs-")
    bucket_arn = f"arn:aws:s3:::{bucket}"

    create = {"Bucket": bucket}
    if region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("job.py", _JOB)
    s3.put_object(Bucket=bucket, Key="code/job.zip", Body=archive.getvalue())

    logs.create_log_group(logGroupName=log_group, tags={"sim2real": _TAG[0]["Value"]})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=log_group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=log_group, logStreamName="job")
    log_group_arn = next(
        g["arn"] for g in logs.describe_log_groups(logGroupNamePrefix=log_group)["logGroups"]
        if g["logGroupName"] == log_group
    ).removesuffix(":*")
    log_stream_arn = f"{log_group_arn}:log-stream:job"

    on_account = {"StringEquals": {"aws:ResourceAccount": account}}
    app_role_arn = _role(iam, app_role, None, {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"{bucket_arn}/code/*"},
            {"Effect": "Allow", "Action": ["logs:PutLogEvents", "logs:DescribeLogStreams"],
             "Resource": f"{log_group_arn}:*"},
            {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"},
        ],
    })
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, app_role), "NoSuchEntity"))
    transfer_role_arn = _role(
        iam,
        transfer_role,
        {"StringEquals": {"aws:SourceAccount": account}},
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow",
                 "Action": ["s3:PutObject", "s3:GetObject", "s3:GetObjectAttributes",
                            "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"],
                 "Resource": f"{bucket_arn}/{_EXPORT_PREFIX}*", "Condition": on_account},
                {"Effect": "Allow",
                 "Action": ["s3:ListBucket", "s3:GetBucketLocation",
                            "s3:ListBucketMultipartUploads"],
                 "Resource": bucket_arn, "Condition": on_account},
            ],
        },
    )
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, transfer_role), "NoSuchEntity"))

    # Registered before the application so it runs after the application is deleted.
    ctx.on_cleanup(_teardown(lambda: _delete_app_snapshots(kda, app, _budget(ctx)),
                             "ResourceNotFoundException"))
    _create_app(kda, app, app_role_arn, bucket, log_stream_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_app(kda, app, _budget(ctx)),
                             "ResourceNotFoundException"))

    kda.start_application(
        ApplicationName=app,
        RunConfiguration={
            "ApplicationRestoreConfiguration": {"ApplicationRestoreType": "SKIP_RESTORE_FROM_SNAPSHOT"}
        },
    )
    status = _poll(
        lambda: kda.describe_application(ApplicationName=app)["ApplicationDetail"]["ApplicationStatus"],
        lambda s: s in ("RUNNING", "READY"),
        f"application {app!r} starting",
        _budget(ctx),
    )
    assert status == "RUNNING", f"the application settled {status!r} after StartApplication"

    def arn_of(name: str) -> re.Pattern:
        return re.compile(
            rf"^arn:aws[a-z-]*:kinesisanalytics:{re.escape(region)}:{account}:snapshot/{re.escape(name)}$"
        )

    # A job still deploying after RUNNING answers ApplicationStateCaptureFailed, which the
    # service says to retry: a few attempts, each under its own name.
    for attempt in range(1, 5):
        source = f"{source_base}-{attempt}"
        made = kda.create_snapshot(ApplicationName=app, SnapshotName=source, Tags=_TAG)
        ctx.on_cleanup(_teardown(lambda n=source: _delete_snapshot(kda, n, _budget(ctx)),
                                 "ResourceNotFoundException"))
        assert arn_of(source).match(made["SnapshotArn"]), f"CreateSnapshot ARN {made!r}"
        assert made["SnapshotStatus"] in ("CREATING", "READY"), f"CreateSnapshot status {made!r}"
        create_op = made["SnapshotOperationId"]
        assert 1 <= len(create_op) <= 64, f"CreateSnapshot operation id {create_op!r}"
        captured = _wait_capture(kda, source, create_op, _budget(ctx))
        if captured["SnapshotOperationStatus"] == "SUCCESSFUL":
            break
        failure = (captured.get("SnapshotOperationFailureDetails") or {}).get("ErrorInfo", {})
        if (failure.get("ErrorCode"), failure.get("ErrorString")) != _RETRY_CAPTURE or attempt == 4:
            raise AssertionError(
                f"CreateSnapshot attempt {attempt} ended {captured!r}; "
                f"job log {_job_errors(logs, log_group)!r}"
            )
    src_info = _poll(
        lambda: kda.describe_snapshot(SnapshotName=source)["SnapshotInfoDetails"],
        lambda i: i["SnapshotStatus"] != "CREATING",
        f"snapshot {source!r} becoming READY",
        _budget(ctx),
    )
    assert src_info["SnapshotStatus"] == "READY", f"created snapshot ended {src_info!r}"
    assert (src_info["SnapshotInitiator"], src_info["SnapshotInitiatorOperation"]) == (
        "USER", "CreateSnapshot"), f"created snapshot initiator {src_info!r}"
    assert src_info.get("RuntimeEnvironment") == "FLINK-1_20", (
        f"created snapshot runtime {src_info.get('RuntimeEnvironment')!r}, expected 'FLINK-1_20'"
    )

    exported = kda.export_snapshot(
        SnapshotName=source,
        ExportDestinationConfiguration={
            "DestinationType": "S3",
            "ExportRoleArn": transfer_role_arn,
            "DestinationS3PrefixLocation": {"BucketARN": bucket_arn, "KeyPrefix": _EXPORT_PREFIX},
        },
    )
    export_op = exported["SnapshotOperationId"]
    assert 1 <= len(export_op) <= 64 and export_op != create_op, f"ExportSnapshot operation id {export_op!r}"
    export_detail = _wait_operation(kda, source, export_op, _budget(ctx))
    assert export_detail["SnapshotOperation"] == "ExportSnapshot", f"export detail {export_detail!r}"
    assert export_detail["SnapshotArn"] == made["SnapshotArn"], f"export detail {export_detail!r}"
    landed = export_detail["SnapshotDestinationLocationDescription"]["S3PrefixLocation"]
    exported_prefix = landed["ExportedPrefix"]
    assert exported_prefix == f"{_EXPORT_PREFIX}{export_op}/data/", (
        f"ExportedPrefix {exported_prefix!r}, expected the prefix, the operation id and data/"
    )
    keys = {
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=exported_prefix)
        for o in page.get("Contents", [])
    }
    assert f"{exported_prefix}_metadata" in keys, f"the export wrote no _metadata; keys {sorted(keys)!r}"

    started = kda.import_snapshot(
        SnapshotName=imported,
        ImportSourceConfiguration={
            "SourceType": "S3",
            "ImportRoleArn": transfer_role_arn,
            "SourceS3PrefixLocation": {"BucketARN": bucket_arn, "KeyPrefix": exported_prefix},
        },
        SnapshotDescription="savepoint read back from its export",
        Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(lambda: _delete_snapshot(kda, imported, _budget(ctx)),
                             "ResourceNotFoundException"))
    assert arn_of(imported).match(started["SnapshotArn"]), f"ImportSnapshot ARN {started!r}"
    assert started["SnapshotStatus"] in ("CREATING", "READY"), f"ImportSnapshot status {started!r}"
    import_op = started["SnapshotOperationId"]
    assert 1 <= len(import_op) <= 64 and import_op != export_op, f"import operation id {import_op!r}"
    import_detail = _wait_operation(kda, imported, import_op, _budget(ctx))
    assert import_detail["SnapshotOperation"] == "ImportSnapshot", f"import detail {import_detail!r}"
    assert import_detail["SnapshotArn"] == started["SnapshotArn"], f"import detail {import_detail!r}"
    read_from = import_detail["SnapshotSourceLocationDescription"]["S3PrefixLocation"]
    assert (read_from["BucketARN"], read_from["KeyPrefix"]) == (bucket_arn, exported_prefix), (
        f"import source location {read_from!r}"
    )

    imp_info = _poll(
        lambda: kda.describe_snapshot(SnapshotName=imported)["SnapshotInfoDetails"],
        lambda i: i["SnapshotStatus"] != "CREATING",
        f"snapshot {imported!r} becoming READY",
        _budget(ctx),
    )
    assert imp_info["SnapshotStatus"] == "READY", f"imported snapshot ended {imp_info!r}"
    assert imp_info["SnapshotInitiatorOperation"] == "ImportSnapshot", f"imported {imp_info!r}"
    assert imp_info["SnapshotDescription"] == "savepoint read back from its export", (
        f"imported description {imp_info.get('SnapshotDescription')!r}"
    )
    assert "RuntimeEnvironment" not in imp_info, (
        f"an imported snapshot reported runtime {imp_info['RuntimeEnvironment']!r}"
    )

    src_ops = _operations(kda, source)
    assert src_ops.get(create_op) == "CreateSnapshot" and src_ops.get(export_op) == "ExportSnapshot", (
        f"operations listed on the created snapshot: {src_ops!r}"
    )
    only_exports = _operations(kda, source, SnapshotOperation="ExportSnapshot")
    assert only_exports == {export_op: "ExportSnapshot"}, f"export-filtered operations {only_exports!r}"
    imp_ops = _operations(kda, imported)
    assert imp_ops == {import_op: "ImportSnapshot"}, f"operations listed on the import {imp_ops!r}"

    from_app = _poll(
        lambda: _names(kda, SourceApplicationName=app),
        lambda names: source in names,
        f"snapshot {source!r} listing under its application",
        _budget(ctx),
    )
    assert imported not in from_app, f"the imported snapshot listed under application {app!r}"
    by_import = _poll(
        lambda: _names(kda, SnapshotInitiatorOperation="ImportSnapshot"),
        lambda names: imported in names,
        f"snapshot {imported!r} listing as imported",
        _budget(ctx),
    )
    assert source not in by_import, "a snapshot made by CreateSnapshot listed as imported"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
