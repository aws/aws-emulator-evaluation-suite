"""custom-checkpointing-turned-off-on-a-ready-application-reads-back-off-until-reset-to-default."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-checkpointing-turned-off-on-a-ready-application-reads-back-off-until-reset-to-default"
GROUP = "checkpointing"
SERVICES = ["kinesisanalyticsv2"]

_FLINK = "FLINK-1_20"
_ENTRY = "pipeline.py"
_PIPELINE = """\
from pyflink.table import EnvironmentSettings, TableEnvironment

t_env = TableEnvironment.create(EnvironmentSettings.in_streaming_mode())
t_env.execute_sql("CREATE TABLE src (v INT) WITH ('connector' = 'datagen')")
t_env.execute_sql("CREATE TABLE dst (v INT) WITH ('connector' = 'blackhole')")
t_env.execute_sql("INSERT INTO dst SELECT v FROM src")
"""
# The values DEFAULT checkpointing pins, whatever was requested (CheckpointConfigurationUpdate).
_DEFAULTS = {"CheckpointingEnabled": True, "CheckpointInterval": 60000,
             "MinPauseBetweenCheckpoints": 5000}


def _teardown(undo, *not_found: str):
    """Run ``undo()`` in cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _package() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(_ENTRY, _PIPELINE)
    return raw.getvalue()


def _drop_bucket(s3, bucket: str) -> None:
    listing = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for obj in listing:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _drop_application(kda, app: str) -> None:
    """Delete the application and poll until DescribeApplication no longer finds it."""
    stamp = kda.describe_application(ApplicationName=app)["ApplicationDetail"]["CreateTimestamp"]
    kda.delete_application(ApplicationName=app, CreateTimestamp=stamp)
    deadline = time.monotonic() + 180.0
    while time.monotonic() < deadline:
        try:
            kda.describe_application(ApplicationName=app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"application {app!r} still describes 180s after its delete")


def _make_application(kda, deadline_s: float, **request) -> dict:
    """CreateApplication, retried while IAM has not yet made the new role assumable."""
    stop = time.monotonic() + deadline_s
    for attempt in range(10):
        try:
            return kda.create_application(**request)["ApplicationDetail"]
        except ClientError as exc:
            if "assume the role" not in exc.response["Error"]["Message"]:
                raise
            if time.monotonic() >= stop:
                raise
        time.sleep(min(1.5 * (attempt + 1), 8.0))
    raise AssertionError("the service never accepted the new execution role")


def _update(kda, **request) -> dict:
    """UpdateApplication, retried while IAM has not yet made the execution role assumable."""
    for attempt in range(10):
        try:
            return kda.update_application(**request)["ApplicationDetail"]
        except ClientError as exc:
            if "assume the role" not in exc.response["Error"]["Message"] or attempt == 9:
                raise
        time.sleep(min(1.5 * (attempt + 1), 8.0))
    raise AssertionError("the service never accepted the execution role for an update")


def _checkpointing(detail: dict) -> dict:
    return detail["ApplicationConfigurationDescription"][
        "FlinkApplicationConfigurationDescription"]["CheckpointConfigurationDescription"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CUSTOM checkpoint update with checkpointing off applies to a READY app as a new version,
    the old version keeps the defaults, and going back to DEFAULT re-pins checkpointing on.
    """
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-ckpt-off-").lower()
    role = ctx.unique_name("sim2real-ckpt-off-role-")
    app = ctx.unique_name("sim2real-ckpt-off-app-")

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})
    s3.put_object(Bucket=bucket, Key="code/pipeline.zip", Body=_package())

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName="code-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/code/*"}]}))

    created = _make_application(
        kda, 150.0, ApplicationName=app, RuntimeEnvironment=_FLINK, ServiceExecutionRole=role_arn,
        ApplicationConfiguration={
            "ApplicationCodeConfiguration": {
                "CodeContentType": "ZIPFILE",
                "CodeContent": {"S3ContentLocation": {
                    "BucketARN": f"arn:{partition}:s3:::{bucket}", "FileKey": "code/pipeline.zip"}},
            },
            "EnvironmentProperties": {"PropertyGroups": [{
                "PropertyGroupId": "kinesis.analytics.flink.run.options",
                "PropertyMap": {"python": _ENTRY}}]},
            # Flink 1.15 and later refuse checkpointing off while snapshots are on.
            "ApplicationSnapshotConfiguration": {"SnapshotsEnabled": False},
        },
        Tags=tag,
    )
    ctx.on_cleanup(_teardown(lambda: _drop_application(kda, app), "ResourceNotFoundException"))
    first = created["ApplicationVersionId"]
    assert created["ApplicationStatus"] == "READY", (
        f"a new application is {created['ApplicationStatus']!r}, not READY")
    initial = _checkpointing(created)
    assert initial == {"ConfigurationType": "DEFAULT", **_DEFAULTS}, (
        f"a new application's checkpointing reads {initial!r}")

    updated = _update(
        kda, ApplicationName=app, CurrentApplicationVersionId=first,
        ApplicationConfigurationUpdate={"FlinkApplicationConfigurationUpdate": {
            "CheckpointConfigurationUpdate": {
                "ConfigurationTypeUpdate": "CUSTOM", "CheckpointingEnabledUpdate": False}}},
    )
    assert updated["ApplicationVersionId"] == first + 1, (
        f"the update answered version {updated['ApplicationVersionId']!r} after {first!r}")

    live = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    assert live["ApplicationStatus"] == "READY", (
        f"the updated application reads {live['ApplicationStatus']!r}, not READY")
    assert live["ApplicationVersionId"] == first + 1, (
        f"DescribeApplication reads version {live['ApplicationVersionId']!r}")
    turned_off = _checkpointing(live)
    assert turned_off.get("ConfigurationType") == "CUSTOM", (
        f"checkpointing type reads {turned_off!r} after the CUSTOM update")
    assert turned_off.get("CheckpointingEnabled") is False, (
        f"checkpointing still reads enabled after it was turned off: {turned_off!r}")

    earlier = kda.describe_application_version(
        ApplicationName=app, ApplicationVersionId=first)["ApplicationVersionDetail"]
    assert _checkpointing(earlier) == initial, (
        f"version {first!r} now reads checkpointing {_checkpointing(earlier)!r}, not {initial!r}")

    reset = _update(
        kda, ApplicationName=app, CurrentApplicationVersionId=first + 1,
        ApplicationConfigurationUpdate={"FlinkApplicationConfigurationUpdate": {
            "CheckpointConfigurationUpdate": {"ConfigurationTypeUpdate": "DEFAULT"}}},
    )
    assert reset["ApplicationVersionId"] == first + 2, (
        f"the reset answered version {reset['ApplicationVersionId']!r}")
    after_reset = _checkpointing(
        kda.describe_application(ApplicationName=app)["ApplicationDetail"])
    assert after_reset == {"ConfigurationType": "DEFAULT", **_DEFAULTS}, (
        f"back on DEFAULT, checkpointing reads {after_reset!r}, not the pinned defaults")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
