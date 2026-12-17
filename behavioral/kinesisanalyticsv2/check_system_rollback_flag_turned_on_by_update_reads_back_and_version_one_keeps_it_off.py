"""system-rollback-flag-turned-on-by-update-reads-back-and-version-one-keeps-it-off."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "system-rollback-flag-turned-on-by-update-reads-back-and-version-one-keeps-it-off"
GROUP = "application-configuration"
SERVICES = ["kinesisanalyticsv2"]

_RUNTIME = "FLINK-1_20"
_PRINCIPAL = "kinesisanalytics.amazonaws.com"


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


def _package() -> bytes:
    """A zip holding one PyFlink entry point; the application is never started."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("entry.py", "print('rollback flag fixture')\n")
    return out.getvalue()


def _remove_bucket(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for obj in listed:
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


def _rollback(config: dict):
    return config.get("ApplicationSystemRollbackConfigurationDescription")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RollbackEnabledUpdate turns system rollback on in a new version that DescribeApplication
    reads back, while version 1 still describes it off; turning it off again mints one more version.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/how-system-rollbacks.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    label = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-kda-rb-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_forgiving(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": label})
    s3.put_object(Bucket=bucket, Key="app/code.zip", Body=_package())

    role = ctx.unique_name("sim2real-kda-rb-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": _PRINCIPAL}, "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_forgiving(lambda: _remove_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN not of the IAM role form for the new role: {role_arn!r}")
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName="code-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/app/code.zip"}]}))

    app = ctx.unique_name("sim2real-kda-rb-app-")
    made = _create(
        kda, ApplicationName=app, RuntimeEnvironment=_RUNTIME, ServiceExecutionRole=role_arn,
        ApplicationConfiguration={"ApplicationCodeConfiguration": {
            "CodeContentType": "ZIPFILE",
            "CodeContent": {"S3ContentLocation": {
                "BucketARN": f"arn:{partition}:s3:::{bucket}", "FileKey": "app/code.zip"}},
        }, "EnvironmentProperties": {"PropertyGroups": [{
            # A zip without a JAR names its Python entry point in this reserved property group.
            "PropertyGroupId": "kinesis.analytics.flink.run.options",
            "PropertyMap": {"python": "entry.py"}}]}},
        Tags=label,
    )
    ctx.on_cleanup(_forgiving(lambda: _remove_application(kda, app), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:{partition}:kinesisanalytics:{re.escape(ctx.region)}:{ctx.account}:application/"
        + re.escape(app), made["ApplicationARN"]), (
        f"CreateApplication returned ARN of shape {made['ApplicationARN']!r}")
    assert made["ApplicationVersionId"] == 1, f"new application at version {made['ApplicationVersionId']!r}"
    initial = _rollback(made["ApplicationConfigurationDescription"])
    assert initial == {"RollbackEnabled": False}, (
        f"a new application describes system rollback as {initial!r}, not off")

    turned_on = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate={
            "ApplicationSystemRollbackConfigurationUpdate": {"RollbackEnabledUpdate": True}},
    )["ApplicationDetail"]
    assert turned_on["ApplicationVersionId"] == 2, (
        f"the rollback update answered version {turned_on['ApplicationVersionId']!r}, not 2")

    current = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    assert current["ApplicationVersionId"] == 2, (
        f"DescribeApplication reports version {current['ApplicationVersionId']!r} after one update")
    assert current["ApplicationStatus"] == "READY", (
        f"a never-started application is {current['ApplicationStatus']!r} after a config update")
    now = _rollback(current["ApplicationConfigurationDescription"])
    assert now == {"RollbackEnabled": True}, f"system rollback reads back as {now!r} after the update"

    first = kda.describe_application_version(ApplicationName=app, ApplicationVersionId=1)[
        "ApplicationVersionDetail"]
    assert first["ApplicationVersionId"] == 1, (
        f"DescribeApplicationVersion(1) answered version {first['ApplicationVersionId']!r}")
    kept = _rollback(first["ApplicationConfigurationDescription"])
    assert kept == {"RollbackEnabled": False}, (
        f"version 1 now describes system rollback as {kept!r}; it was created with it off")

    turned_off = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=2,
        ApplicationConfigurationUpdate={
            "ApplicationSystemRollbackConfigurationUpdate": {"RollbackEnabledUpdate": False}},
    )["ApplicationDetail"]
    assert turned_off["ApplicationVersionId"] == 3, (
        f"turning rollback off answered version {turned_off['ApplicationVersionId']!r}, not 3")
    final = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    off = _rollback(final["ApplicationConfigurationDescription"])
    assert (final["ApplicationVersionId"], off) == (3, {"RollbackEnabled": False}), (
        f"after turning rollback off the application reads {final['ApplicationVersionId']!r}, {off!r}")
    second = kda.describe_application_version(ApplicationName=app, ApplicationVersionId=2)[
        "ApplicationVersionDetail"]
    on_in_two = _rollback(second["ApplicationConfigurationDescription"])
    assert on_in_two == {"RollbackEnabled": True}, (
        f"version 2 describes system rollback as {on_in_two!r} once version 3 exists")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
