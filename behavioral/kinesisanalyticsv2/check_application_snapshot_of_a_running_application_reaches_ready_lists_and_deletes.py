"""application-snapshot-of-a-running-application-reaches-ready-lists-and-deletes."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "application-snapshot-of-a-running-application-reaches-ready-lists-and-deletes"
GROUP = "application-snapshots"
SERVICES = ["kinesisanalyticsv2"]

_RUNTIME = "FLINK-1_20"
_RUN_OPTIONS = {"PropertyGroupId": "kinesis.analytics.flink.run.options",
                "PropertyMap": {"python": "entry.py"}}
_START_BUDGET_S = 900.0
_SNAPSHOT_BUDGET_S = 420.0
_STOP_BUDGET_S = 420.0

# An unbounded job on connectors that ship with Flink: a slow generator feeding a discarding sink.
_JOB = """\
from pyflink.table import EnvironmentSettings, TableEnvironment

tenv = TableEnvironment.create(EnvironmentSettings.in_streaming_mode())
tenv.execute_sql(
    "CREATE TABLE source_rows (k INT, v STRING) WITH ("
    "'connector' = 'datagen', 'rows-per-second' = '2', 'fields.k.min' = '1', 'fields.k.max' = '9')"
)
tenv.execute_sql("CREATE TABLE sink_rows (k INT, v STRING) WITH ('connector' = 'blackhole')")
tenv.execute_sql("INSERT INTO sink_rows SELECT k, v FROM source_rows")
"""


def _forgiving(undo, *gone: str):
    """Run ``undo()`` at cleanup; only the resource's own not-found codes count as already gone."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return _do


def _remove_bucket(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _stop_and_remove(kda, name: str, budget_s: float) -> None:
    """Force-stop a running application (no snapshot is taken), delete it once READY, wait it out."""
    deadline = time.monotonic() + budget_s
    while True:
        detail = kda.describe_application(ApplicationName=name)["ApplicationDetail"]
        state = detail["ApplicationStatus"]
        if state == "READY":
            kda.delete_application(ApplicationName=name, CreateTimestamp=detail["CreateTimestamp"])
            break
        if state == "RUNNING":
            kda.stop_application(ApplicationName=name, Force=True)
        if time.monotonic() >= deadline:
            raise AssertionError(f"application {name} still {state} when its delete was due")
        time.sleep(2)
    while time.monotonic() < deadline:
        try:
            kda.describe_application(ApplicationName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"application {name} still describes {budget_s:.0f}s after its delete")


def _remove_snapshots(kda, name: str) -> None:
    """Delete every application snapshot that is READY or FAILED; the application must exist."""
    for page in kda.get_paginator("list_application_snapshots").paginate(ApplicationName=name):
        for snap in page["SnapshotSummaries"]:
            if snap["SnapshotStatus"] in ("READY", "FAILED"):
                kda.delete_application_snapshot(
                    ApplicationName=name, SnapshotName=snap["SnapshotName"],
                    SnapshotCreationTimestamp=snap["SnapshotCreationTimestamp"])


def _code_and_role(ctx, s3, iam, label) -> tuple[dict, str]:
    """A bucket holding a PyFlink zip and a role the service may assume to read it."""
    bucket = ctx.unique_name("sim2real-kda-snap-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_forgiving(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": label})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("entry.py", _JOB)
    s3.put_object(Bucket=bucket, Key="s/code.zip", Body=blob.getvalue())

    role = ctx.unique_name("sim2real-kda-snap-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_forgiving(lambda: _remove_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN not of the IAM role form for the new role: {role_arn!r}")
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName="code-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/s/code.zip"}]}))
    code = {"CodeContentType": "ZIPFILE", "CodeContent": {"S3ContentLocation": {
        "BucketARN": f"arn:{partition}:s3:::{bucket}", "FileKey": "s/code.zip"}}}
    return code, role_arn


def _create(kda, **request) -> dict:
    """CreateApplication, retried a bounded number of times while the new role is not assumable."""
    for attempt in range(10):
        try:
            return kda.create_application(**request)["ApplicationDetail"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "assume the role" not in err["Message"]:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the execution role was never assumable by the service")



def _budget(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(30.0, min(ceiling, left - 180.0))


def _run_until_running(kda, app: str, budget_s: float) -> None:
    """StartApplication without a restore, then poll until RUNNING; a fall back to READY fails."""
    kda.start_application(ApplicationName=app, RunConfiguration={
        "ApplicationRestoreConfiguration": {"ApplicationRestoreType": "SKIP_RESTORE_FROM_SNAPSHOT"}})
    deadline = time.monotonic() + budget_s
    while True:
        state = kda.describe_application(ApplicationName=app)["ApplicationDetail"][
            "ApplicationStatus"]
        if state == "RUNNING":
            return
        if state not in ("STARTING", "READY") or time.monotonic() >= deadline:
            raise AssertionError(f"the started application is {state!r}, not RUNNING")
        time.sleep(2)


def _snapshot_until_ready(kda, app: str, base: str, budget_s: float) -> tuple[str, dict]:
    """CreateApplicationSnapshot and poll DescribeApplicationSnapshot to READY.

    A capture taken while the job's tasks are still deploying ends FAILED; a fresh name is retried.
    """
    deadline = time.monotonic() + budget_s
    for attempt in range(4):
        name = base if attempt == 0 else f"{base}-{attempt}"
        kda.create_application_snapshot(ApplicationName=app, SnapshotName=name)
        while True:
            snap = kda.describe_application_snapshot(ApplicationName=app, SnapshotName=name)[
                "SnapshotDetails"]
            if snap["SnapshotStatus"] != "CREATING" or time.monotonic() >= deadline:
                break
            time.sleep(2)
        if snap["SnapshotStatus"] == "READY":
            return name, snap
        if snap["SnapshotStatus"] != "FAILED" or time.monotonic() >= deadline:
            raise AssertionError(f"snapshot {name} ended {snap['SnapshotStatus']!r}, not READY")
        time.sleep(min(4 * 2 ** attempt, 30))
    raise AssertionError(f"no application snapshot reached READY within {budget_s:.0f}s")


def _refused(call) -> tuple[str, str]:
    """Run a call that must be refused; return its (code, message), and fail if it succeeds."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call was accepted; a refusal was expected")


def _listed(kda, app: str) -> dict:
    rows = {}
    for page in kda.get_paginator("list_application_snapshots").paginate(ApplicationName=app):
        rows.update({s["SnapshotName"]: s for s in page["SnapshotSummaries"]})
    return rows


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateApplicationSnapshot of a RUNNING application reaches READY in DescribeApplicationSnapshot
    for the running version, lists under the application, is not found once deleted, and a
    second DeleteApplicationSnapshot of it is refused as not found.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/apiv2/API_DescribeApplicationSnapshot.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    label = [{"Key": "sim2real", "Value": CHECK}]
    code, role_arn = _code_and_role(ctx, ctx.client("s3"), ctx.client("iam"), label)

    app = ctx.unique_name("sim2real-kda-snap-app-")
    made = _create(
        kda, ApplicationName=app, RuntimeEnvironment=_RUNTIME, ServiceExecutionRole=role_arn,
        ApplicationConfiguration={
            "ApplicationCodeConfiguration": code,
            "EnvironmentProperties": {"PropertyGroups": [_RUN_OPTIONS]},
            "ApplicationSnapshotConfiguration": {"SnapshotsEnabled": True},
            "FlinkApplicationConfiguration": {"ParallelismConfiguration": {
                "ConfigurationType": "CUSTOM", "Parallelism": 1, "ParallelismPerKPU": 1,
                "AutoScalingEnabled": False}},
        },
        Tags=label,
    )
    ctx.on_cleanup(_forgiving(lambda: _stop_and_remove(kda, app, _STOP_BUDGET_S),
                              "ResourceNotFoundException"))
    ctx.on_cleanup(_forgiving(lambda: _remove_snapshots(kda, app), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kinesisanalytics:{re.escape(ctx.region)}:{ctx.account}:application/"
        + re.escape(app), made["ApplicationARN"]), (
        f"CreateApplication returned ARN of shape {made['ApplicationARN']!r}")

    _run_until_running(kda, app, _budget(ctx, _START_BUDGET_S))
    version = kda.describe_application(ApplicationName=app)["ApplicationDetail"][
        "ApplicationVersionId"]

    base = ctx.unique_name("sim2real-kda-snap-")
    name, snap = _snapshot_until_ready(kda, app, base, _budget(ctx, _SNAPSHOT_BUDGET_S))
    assert snap["SnapshotName"] == name, f"DescribeApplicationSnapshot named {snap['SnapshotName']!r}"
    assert snap["ApplicationVersionId"] == version, (
        f"the snapshot records version {snap['ApplicationVersionId']!r}; the application runs "
        f"version {version!r}")
    assert snap.get("RuntimeEnvironment") == _RUNTIME, (
        f"the snapshot records runtime {snap.get('RuntimeEnvironment')!r}")
    stamp = snap["SnapshotCreationTimestamp"]

    rows = _listed(kda, app)
    assert name in rows, f"ListApplicationSnapshots omits the READY snapshot: {sorted(rows)!r}"
    assert (rows[name]["SnapshotStatus"], rows[name]["ApplicationVersionId"]) == ("READY", version), (
        f"ListApplicationSnapshots row of the snapshot: {rows[name]!r}")

    kda.delete_application_snapshot(
        ApplicationName=app, SnapshotName=name, SnapshotCreationTimestamp=stamp)
    deadline = time.monotonic() + _budget(ctx, _SNAPSHOT_BUDGET_S)
    while True:
        try:
            left = kda.describe_application_snapshot(ApplicationName=app, SnapshotName=name)[
                "SnapshotDetails"]["SnapshotStatus"]
        except ClientError as exc:
            gone = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        if left != "DELETING" or time.monotonic() >= deadline:
            raise AssertionError(f"the deleted snapshot still describes as {left!r}")
        time.sleep(2)
    assert gone == ("ResourceNotFoundException",
                    f"Snapshot '{name}' does not exist for application {app}."), (
        f"DescribeApplicationSnapshot of the deleted snapshot answered {gone!r}")
    assert name not in _listed(kda, app), "ListApplicationSnapshots still lists the deleted snapshot"

    again = _refused(lambda: kda.delete_application_snapshot(
        ApplicationName=app, SnapshotName=name, SnapshotCreationTimestamp=stamp))
    assert again == gone, (
        f"a second DeleteApplicationSnapshot of the deleted snapshot answered {again!r}, "
        f"expected {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
