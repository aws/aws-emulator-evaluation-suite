"""custom-metrics-level-under-default-monitoring-configuration-type-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'custom-metrics-level-under-default-monitoring-configuration-type-rejected'
GROUP = 'monitoring'
SERVICES = ['kinesisanalyticsv2']

_RUNTIME = "FLINK-1_20"
_CODE = "metrics.zip"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _denied(fn) -> tuple[str, str]:
    """The (code, message) of ``fn``'s refusal; a success raises with what came back."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was accepted: {resp.get('ApplicationDetail', resp)!r}")


def _remove_bucket(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    if listed:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]})
    s3.delete_bucket(Bucket=bucket)


def _remove_application(kda, app: str) -> None:
    created = kda.describe_application(ApplicationName=app)["ApplicationDetail"]["CreateTimestamp"]
    kda.delete_application(ApplicationName=app, CreateTimestamp=created)
    for _ in range(60):
        try:
            kda.describe_application(ApplicationName=app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"application {app} still exists two minutes after its delete")


def _monitoring(detail: dict) -> tuple:
    flink = detail["ApplicationConfigurationDescription"]["FlinkApplicationConfigurationDescription"]
    mon = flink["MonitoringConfigurationDescription"]
    return mon.get("ConfigurationType"), mon.get("MetricsLevel")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateApplication accepts the PARALLELISM metrics level; UpdateApplication refuses a custom
    level sent with ConfigurationTypeUpdate DEFAULT and applies it under CUSTOM.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/cloudwatch-logs-levels.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-kdamon-").lower()
    loc = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **loc)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("main.py", "LEVEL = 'parallelism'\n")
    s3.put_object(Bucket=bucket, Key=_CODE, Body=blob.getvalue())

    role = ctx.unique_name("sim2real-kdamon-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    part = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName="fetch-code", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
            "Resource": f"arn:{part}:s3:::{bucket}/{_CODE}"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="fetch-code"), "NoSuchEntity"))

    app = ctx.unique_name("sim2real-kdamon-")
    for attempt in range(8):
        try:
            made = kda.create_application(
                ApplicationName=app, RuntimeEnvironment=_RUNTIME, ServiceExecutionRole=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
                ApplicationConfiguration={
                    "ApplicationCodeConfiguration": {
                        "CodeContentType": "ZIPFILE",
                        "CodeContent": {"S3ContentLocation": {
                            "BucketARN": f"arn:{part}:s3:::{bucket}", "FileKey": _CODE}}},
                    "FlinkApplicationConfiguration": {"MonitoringConfiguration": {
                        "ConfigurationType": "CUSTOM", "MetricsLevel": "PARALLELISM"}},
                    "EnvironmentProperties": {"PropertyGroups": [{
                        "PropertyGroupId": "kinesis.analytics.flink.run.options",
                        "PropertyMap": {"python": "main.py"}}]}})
            break
        except ClientError as exc:
            # Until the new role propagates the service cannot assume it.
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "role" not in err.get("Message", ""):
                raise
            if attempt == 7:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(_teardown(lambda: _remove_application(kda, app), "ResourceNotFoundException"))
    assert made["ApplicationDetail"]["ApplicationVersionId"] == 1, (
        f"a new application is version {made['ApplicationDetail']['ApplicationVersionId']!r}")

    created = _monitoring(kda.describe_application(ApplicationName=app)["ApplicationDetail"])
    assert created == ("CUSTOM", "PARALLELISM"), (
        f"an application created with the PARALLELISM level reads back as {created!r}")

    got = _denied(lambda: kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate={"FlinkApplicationConfigurationUpdate": {
            "MonitoringConfigurationUpdate": {
                "ConfigurationTypeUpdate": "DEFAULT", "MetricsLevelUpdate": "TASK"}}}))
    assert got == ("InvalidArgumentException",
                   "You are trying to provide custom values for the monitoring configuration. "
                   "Please update using ConfigurationTypeUpdate as CUSTOM if you intend to use "
                   "custom values for monitoring configuration."), (
        f"a TASK level under ConfigurationTypeUpdate DEFAULT drew {got!r}")

    held = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    assert (held["ApplicationVersionId"], _monitoring(held)) == (1, ("CUSTOM", "PARALLELISM")), (
        f"after the refusal the application is version {held['ApplicationVersionId']!r} with "
        f"monitoring {_monitoring(held)!r}; the refused update must change nothing")

    applied = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate={"FlinkApplicationConfigurationUpdate": {
            "MonitoringConfigurationUpdate": {
                "ConfigurationTypeUpdate": "CUSTOM", "MetricsLevelUpdate": "TASK"}}})
    assert applied["ApplicationDetail"]["ApplicationVersionId"] == 2, (
        f"the CUSTOM update produced version {applied['ApplicationDetail']['ApplicationVersionId']!r}")

    now = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    assert _monitoring(now) == ("CUSTOM", "TASK"), (
        f"after the CUSTOM update monitoring reads {_monitoring(now)!r}, expected CUSTOM/TASK")

    first = _monitoring(kda.describe_application_version(
        ApplicationName=app, ApplicationVersionId=1)["ApplicationVersionDetail"])
    assert first == ("CUSTOM", "PARALLELISM"), (
        f"application version 1 now records monitoring {first!r}, expected CUSTOM/PARALLELISM")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
