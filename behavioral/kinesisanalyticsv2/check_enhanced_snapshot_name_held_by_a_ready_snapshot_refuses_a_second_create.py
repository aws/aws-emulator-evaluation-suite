"""enhanced-snapshot-name-held-by-a-ready-snapshot-refuses-a-second-create."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enhanced-snapshot-name-held-by-a-ready-snapshot-refuses-a-second-create"
GROUP = "enhanced-snapshots"
SERVICES = ["kinesisanalyticsv2"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_FLINK = "FLINK-1_20"
_STEP_BUDGET_S = 600.0
# What a capture reports while the job's tasks are still deploying; the service says to retry.
_STILL_DEPLOYING = (
    "ApplicationStateCaptureFailed",
    "The application state could not be captured. If logging is enabled, check the "
    "application's CloudWatch logs for details, then retry.",
)

# Generated numbers into a sink that drops them: a stream job using only built-in connectors.
_PIPELINE = """\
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _window(ctx) -> float:
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return max(45.0, min(_STEP_BUDGET_S, left - 150.0))


def _until(read, ok, label: str, budget_s: float):
    """Read until ``ok(value)``; raise with the last value once the budget is spent."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _snapshot(kda, name: str) -> dict:
    return kda.describe_snapshot(SnapshotName=name)["SnapshotInfoDetails"]


def _gone(kda, name: str) -> bool:
    try:
        _snapshot(kda, name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_snapshot(kda, name: str, budget_s: float) -> None:
    """Wait for the snapshot to settle, delete it, and wait until it no longer describes."""
    info = _until(lambda: _snapshot(kda, name),
                  lambda i: i["SnapshotStatus"] != "CREATING",
                  f"snapshot {name!r} settling before its delete", budget_s)
    kda.delete_snapshot(SnapshotName=name,
                        SnapshotCreationTimestamp=info["SnapshotCreationTimestamp"])
    _until(lambda: _gone(kda, name), bool, f"snapshot {name!r} deleting", budget_s)


def _remove_app_snapshots(kda, app: str, budget_s: float) -> None:
    """Delete every enhanced snapshot the application left behind, system ones included."""
    names = [s["SnapshotName"]
             for page in kda.get_paginator("list_snapshots").paginate(SourceApplicationName=app)
             for s in page["SnapshotInfoList"]]
    for name in names:
        _teardown(lambda n=name: _remove_snapshot(kda, n, budget_s), "ResourceNotFoundException")()


def _remove_app(kda, app: str, budget_s: float) -> None:
    """Force-stop a running application, delete it once READY, and wait until it is gone."""
    stopped = []

    def settled():
        detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
        if detail["ApplicationStatus"] == "RUNNING" and not stopped:
            kda.stop_application(ApplicationName=app, Force=True)
            stopped.append(True)
        return detail

    detail = _until(settled, lambda d: d["ApplicationStatus"] == "READY",
                    f"application {app!r} stopping", budget_s)
    kda.delete_application(ApplicationName=app, CreateTimestamp=detail["CreateTimestamp"])

    def absent() -> bool:
        try:
            kda.describe_application(ApplicationName=app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _until(absent, bool, f"application {app!r} deleting", budget_s)


def _make_app(kda, **request) -> dict:
    """CreateApplication, retried a bounded number of times while the new role is not assumable."""
    for attempt in range(10):
        try:
            return kda.create_application(**request)["ApplicationDetail"]
        except ClientError as exc:
            if "assume the role" not in exc.response["Error"]["Message"] or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the execution role never became assumable")


def _op_id(answer: dict, call: str) -> str:
    """The SnapshotOperationId ``call`` answered, held to the model's 1-64 character string."""
    op = answer.get("SnapshotOperationId")
    assert isinstance(op, str) and 1 <= len(op) <= 64, (
        f"{call} answered SnapshotOperationId {op!r}, not a 1-64 character string")
    return op


def _capture(ctx, kda, app: str, base: str, budget_s: float) -> tuple[str, dict, dict]:
    """CreateSnapshot under a fresh name until one is READY: ``(name, answer, description)``."""
    for attempt in range(1, 6):
        name = f"{base}-{attempt}"
        answer = kda.create_snapshot(ApplicationName=app, SnapshotName=name, Tags=_LABEL)
        ctx.on_cleanup(_teardown(lambda n=name: _remove_snapshot(kda, n, _window(ctx)),
                                 "ResourceNotFoundException"))
        op_id = _op_id(answer, "CreateSnapshot")
        operation = _until(
            lambda n=name, op=op_id: kda.describe_snapshot_operation(
                SnapshotName=n, SnapshotOperationId=op)["SnapshotOperationInfoDetails"],
            lambda d: d["SnapshotOperationStatus"] != "IN_PROGRESS",
            f"capture of {name!r} finishing", budget_s)
        if operation["SnapshotOperationStatus"] == "SUCCESSFUL":
            info = _until(lambda n=name: _snapshot(kda, n),
                          lambda i: i["SnapshotStatus"] != "CREATING",
                          f"snapshot {name!r} becoming READY", budget_s)
            assert info["SnapshotStatus"] == "READY", f"a successful capture left {info!r}"
            return name, answer, info
        error = (operation.get("SnapshotOperationFailureDetails") or {}).get("ErrorInfo") or {}
        if (error.get("ErrorCode"), error.get("ErrorString")) != _STILL_DEPLOYING:
            raise AssertionError(f"capture {attempt} of the RUNNING application ended {operation!r}")
        time.sleep(min(4 * attempt, 16))
    raise AssertionError("no capture of the RUNNING application reached READY in five attempts")


def _operations(kda, name: str) -> dict[str, str]:
    ops: dict[str, str] = {}
    token = None
    while True:
        page = kda.list_snapshot_operations(SnapshotName=name, **({"NextToken": token} if token else {}))
        ops.update({o["SnapshotOperationId"]: o["SnapshotOperation"]
                    for o in page["SnapshotOperationInfoList"]})
        token = page.get("NextToken")
        if not token:
            return ops


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A READY enhanced snapshot holds its name: CreateSnapshot reusing it is refused and changes
    nothing, and once the snapshot is deleted the same name is accepted again.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/snapshots-manage.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    account, region = ctx.account, ctx.region

    bucket = ctx.unique_name("sim2real-behav-kdaname-").lower()
    app = ctx.unique_name("sim2real-behav-kdaname-app-")
    role = ctx.unique_name("sim2real-behav-kdaname-run-")
    base = ctx.unique_name("sim2real-behav-kdaname-")

    placement = {} if region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("pipeline.py", _PIPELINE)
    s3.put_object(Bucket=bucket, Key="app/pipeline.zip", Body=blob.getvalue())

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }]}),
        Tags=_LABEL,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    iam.put_role_policy(RoleName=role, PolicyName="code", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"{bucket_arn}/app/*"}],
    }))

    # Registered before the application, so it runs once the application is gone.
    ctx.on_cleanup(_teardown(lambda: _remove_app_snapshots(kda, app, _window(ctx)),
                             "ResourceNotFoundException"))
    created = _make_app(
        kda,
        ApplicationName=app,
        RuntimeEnvironment=_FLINK,
        ServiceExecutionRole=role_arn,
        ApplicationConfiguration={
            "ApplicationCodeConfiguration": {
                "CodeContent": {"S3ContentLocation": {"BucketARN": bucket_arn,
                                                      "FileKey": "app/pipeline.zip"}},
                "CodeContentType": "ZIPFILE",
            },
            "EnvironmentProperties": {"PropertyGroups": [{
                "PropertyGroupId": "kinesis.analytics.flink.run.options",
                "PropertyMap": {"python": "pipeline.py"},
            }]},
            "FlinkApplicationConfiguration": {"ParallelismConfiguration": {
                "ConfigurationType": "CUSTOM", "Parallelism": 1, "ParallelismPerKPU": 1,
                "AutoScalingEnabled": False}},
            "ApplicationSnapshotConfiguration": {"SnapshotsEnabled": False,
                                                 "SnapshotMode": "ENHANCED_SNAPSHOTS"},
        },
        Tags=_LABEL,
    )
    ctx.on_cleanup(_teardown(lambda: _remove_app(kda, app, _window(ctx)),
                             "ResourceNotFoundException"))

    kda.start_application(ApplicationName=app, RunConfiguration={
        "ApplicationRestoreConfiguration": {"ApplicationRestoreType": "SKIP_RESTORE_FROM_SNAPSHOT"}})
    status = _until(
        lambda: kda.describe_application(ApplicationName=app)["ApplicationDetail"]["ApplicationStatus"],
        lambda s: s not in ("STARTING", "UPDATING"), f"application {app!r} starting", _window(ctx))
    assert status == "RUNNING", f"the application settled {status!r} after StartApplication"

    name, made, held = _capture(ctx, kda, app, base, _window(ctx))
    snapshot_arn = made["SnapshotArn"]
    assert re.fullmatch(rf"arn:{partition}:kinesisanalytics:{re.escape(region)}:{account}:snapshot/"
                        + re.escape(name), snapshot_arn), (
        f"CreateSnapshot answered ARN {snapshot_arn!r}, not snapshot/<name> in this account")
    ops_before = _operations(kda, name)
    assert ops_before == {made["SnapshotOperationId"]: "CreateSnapshot"}, (
        f"the READY snapshot lists operations {ops_before!r}, expected only its CreateSnapshot")

    again = _refusal(lambda: kda.create_snapshot(ApplicationName=app, SnapshotName=name,
                                                 SnapshotDescription="second use of the name"))
    assert again == ("ResourceInUseException", (
        f"Snapshot with name {name} already exists under account {account}. "
        "Delete the existing snapshot before reusing the name.")), (
        f"CreateSnapshot reusing a READY snapshot's name answered {again!r}")

    after = _snapshot(kda, name)
    kept = {k: after.get(k) for k in ("SnapshotArn", "SnapshotStatus", "SnapshotCreationTimestamp",
                                      "SnapshotDescription")}
    want = {"SnapshotArn": snapshot_arn, "SnapshotStatus": "READY",
            "SnapshotCreationTimestamp": held["SnapshotCreationTimestamp"],
            "SnapshotDescription": held.get("SnapshotDescription")}
    assert kept == want, f"the refused create changed the snapshot: {kept!r}, expected {want!r}"
    ops_after = _operations(kda, name)
    assert ops_after == ops_before, f"the refused create added an operation: {ops_after!r}"

    _remove_snapshot(kda, name, _window(ctx))
    missing = _refusal(lambda: _snapshot(kda, name))
    assert missing == ("ResourceNotFoundException",
                       f"Snapshot '{name}' does not exist for account '{account}'"), (
        f"DescribeSnapshot of the deleted snapshot answered {missing!r}")

    reused = kda.create_snapshot(ApplicationName=app, SnapshotName=name, Tags=_LABEL)
    reused_op = _op_id(reused, "CreateSnapshot under the reused name")
    assert reused["SnapshotArn"] == snapshot_arn, (
        f"the reused name got ARN {reused['SnapshotArn']!r}, the deleted snapshot had {snapshot_arn!r}")
    redone = _until(lambda: _snapshot(kda, name),
                    lambda i: i["SnapshotStatus"] != "CREATING",
                    f"snapshot {name!r} under its reused name becoming READY", _window(ctx))
    assert redone["SnapshotStatus"] == "READY", f"the snapshot under the reused name ended {redone!r}"
    assert redone["SnapshotCreationTimestamp"] >= held["SnapshotCreationTimestamp"], (
        f"the new snapshot's creation time {redone['SnapshotCreationTimestamp']!r} precedes the "
        f"deleted one's {held['SnapshotCreationTimestamp']!r}")
    ops_new = _operations(kda, name)
    assert ops_new == {reused_op: "CreateSnapshot"}, (
        f"the snapshot under the reused name lists {ops_new!r}, expected only its own create")

    # Torn down inside the check's own budget; the registered cleanups then find nothing left.
    _remove_app(kda, app, _window(ctx))
    _remove_app_snapshots(kda, app, _window(ctx))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
