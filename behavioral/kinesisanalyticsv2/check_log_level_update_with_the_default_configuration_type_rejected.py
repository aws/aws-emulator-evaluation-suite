"""log-level-update-with-the-default-configuration-type-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-level-update-with-the-default-configuration-type-rejected"
GROUP = "application-monitoring"
SERVICES = ["kinesisanalyticsv2"]

_RUNTIME = "FLINK-1_20"
_RUN_OPTIONS = {"PropertyGroupId": "kinesis.analytics.flink.run.options",
                "PropertyMap": {"python": "entry.py"}}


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


def _remove_application(kda, name: str) -> None:
    """DeleteApplication with the creation stamp it needs, then wait until it no longer describes."""
    stamp = kda.describe_application(ApplicationName=name)["ApplicationDetail"]["CreateTimestamp"]
    kda.delete_application(ApplicationName=name, CreateTimestamp=stamp)
    deadline = time.monotonic() + 180.0
    while time.monotonic() < deadline:
        try:
            kda.describe_application(ApplicationName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"application {name} still describes 180s after DeleteApplication")


def _code_and_role(ctx, s3, iam, label) -> tuple[dict, str]:
    """A bucket holding a PyFlink zip and a role the service may assume to read it."""
    bucket = ctx.unique_name("sim2real-kda-log-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_forgiving(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": label})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("entry.py", "print('log level fixture')\n")
    s3.put_object(Bucket=bucket, Key="l/code.zip", Body=blob.getvalue())

    role = ctx.unique_name("sim2real-kda-log-role-")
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
            "Resource": f"arn:{partition}:s3:::{bucket}/l/code.zip"}]}))
    code = {"CodeContentType": "ZIPFILE", "CodeContent": {"S3ContentLocation": {
        "BucketARN": f"arn:{partition}:s3:::{bucket}", "FileKey": "l/code.zip"}}}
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



def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _monitoring(kda, app: str) -> tuple[int, dict]:
    detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    return detail["ApplicationVersionId"], detail["ApplicationConfigurationDescription"][
        "FlinkApplicationConfigurationDescription"]["MonitoringConfigurationDescription"]


def _set_monitoring(kda, app: str, version: int, **update):
    return kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=version,
        ApplicationConfigurationUpdate={"FlinkApplicationConfigurationUpdate": {
            "MonitoringConfigurationUpdate": update}})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateApplication refuses a LogLevelUpdate whose ConfigurationTypeUpdate is DEFAULT and leaves
    the version and log level as they were; the same LogLevelUpdate with CUSTOM is applied.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/cloudwatch-logs.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    label = [{"Key": "sim2real", "Value": CHECK}]
    code, role_arn = _code_and_role(ctx, ctx.client("s3"), ctx.client("iam"), label)

    app = ctx.unique_name("sim2real-kda-log-app-")
    made = _create(
        kda, ApplicationName=app, RuntimeEnvironment=_RUNTIME, ServiceExecutionRole=role_arn,
        ApplicationConfiguration={"ApplicationCodeConfiguration": code,
                                  "EnvironmentProperties": {"PropertyGroups": [_RUN_OPTIONS]}},
        Tags=label,
    )
    ctx.on_cleanup(_forgiving(lambda: _remove_application(kda, app), "ResourceNotFoundException"))
    assert made["ApplicationVersionId"] == 1, f"new application at version {made['ApplicationVersionId']!r}"
    before = _monitoring(kda, app)
    defaults = {"ConfigurationType": "DEFAULT", "MetricsLevel": "APPLICATION", "LogLevel": "INFO"}
    assert before == (1, defaults), f"a new application's monitoring reads {before!r}"

    got = _refusal(lambda: _set_monitoring(
        kda, app, 1, ConfigurationTypeUpdate="DEFAULT", LogLevelUpdate="DEBUG"))
    assert got == ("InvalidArgumentException",
                   "You are trying to provide custom values for the monitoring configuration. "
                   "Please update using ConfigurationTypeUpdate as CUSTOM if you intend to use "
                   "custom values for monitoring configuration."), (
        f"DEFAULT with LogLevelUpdate answered {got!r}")
    unchanged = _monitoring(kda, app)
    assert unchanged == before, f"after the refused update the application reads {unchanged!r}"

    applied = _set_monitoring(kda, app, 1, ConfigurationTypeUpdate="CUSTOM", LogLevelUpdate="DEBUG")
    assert applied["ApplicationDetail"]["ApplicationVersionId"] == 2, (
        f"the CUSTOM update answered version {applied['ApplicationDetail']['ApplicationVersionId']!r}")
    after = _monitoring(kda, app)
    want = {"ConfigurationType": "CUSTOM", "MetricsLevel": "APPLICATION", "LogLevel": "DEBUG"}
    assert after == (2, want), f"after the CUSTOM log level update the application reads {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
