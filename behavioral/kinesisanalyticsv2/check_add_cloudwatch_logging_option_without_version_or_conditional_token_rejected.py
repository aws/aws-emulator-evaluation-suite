"""add-cloudwatch-logging-option-without-version-or-conditional-token-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'add-cloudwatch-logging-option-without-version-or-conditional-token-rejected'
GROUP = 'logging-options'
SERVICES = ['kinesisanalyticsv2']

_RUNTIME = "FLINK-1_20"
_OBJECT = "app.zip"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """(code, message) AWS refuses ``fn`` with; raises if the call goes through."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _delete_app_and_wait(kda, app: str) -> None:
    stamp = kda.describe_application(ApplicationName=app)["ApplicationDetail"]["CreateTimestamp"]
    kda.delete_application(ApplicationName=app, CreateTimestamp=stamp)
    for _ in range(60):
        try:
            kda.describe_application(ApplicationName=app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"{app} could still be described two minutes after DeleteApplication")


def _logging_arns(kda, app: str) -> tuple[int, list[str]]:
    detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    return detail["ApplicationVersionId"], [
        o["LogStreamARN"] for o in detail.get("CloudWatchLoggingOptionDescriptions", [])]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Flink application refuses a new CloudWatch logging option that carries neither
    CurrentApplicationVersionId nor ConditionalToken, and adds it once the version id is sent.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/apiv2/API_AddApplicationCloudWatchLoggingOption.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-kdalog-").lower()
    region_cfg = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **region_cfg)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w") as zf:
        zf.writestr("main.py", "LOGGING = True\n")
    s3.put_object(Bucket=bucket, Key=_OBJECT, Body=zipped.getvalue())

    group = ctx.unique_name("/sim2real/kdalog-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="flink")

    role = ctx.unique_name("sim2real-kdalog-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    stream_arn = (f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}"
                  ":log-stream:flink")
    iam.put_role_policy(RoleName=role, PolicyName="code-and-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:{partition}:s3:::{bucket}/{_OBJECT}"},
            {"Effect": "Allow", "Action": ["logs:PutLogEvents", "logs:DescribeLogStreams"],
             "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"},
        ]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="code-and-logs"),
        "NoSuchEntity"))

    app = ctx.unique_name("sim2real-kdalog-")
    for attempt in range(8):
        try:
            kda.create_application(
                ApplicationName=app, RuntimeEnvironment=_RUNTIME, ServiceExecutionRole=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
                ApplicationConfiguration={
                    "ApplicationCodeConfiguration": {
                        "CodeContentType": "ZIPFILE",
                        "CodeContent": {"S3ContentLocation": {
                            "BucketARN": f"arn:{partition}:s3:::{bucket}", "FileKey": _OBJECT}}},
                    "EnvironmentProperties": {"PropertyGroups": [{
                        "PropertyGroupId": "kinesis.analytics.flink.run.options",
                        "PropertyMap": {"python": "main.py"}}]}})
            break
        except ClientError as exc:
            # IAM propagation: the service may not be able to assume a role this new yet.
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "role" not in err.get("Message", ""):
                raise
            if attempt == 7:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(_teardown(lambda: _delete_app_and_wait(kda, app), "ResourceNotFoundException"))

    start_version, start_arns = _logging_arns(kda, app)
    assert (start_version, start_arns) == (1, []), (
        f"a new application read as version {start_version!r} with logging streams "
        f"{len(start_arns)}, expected version 1 and none")

    got = _rejection(lambda: kda.add_application_cloud_watch_logging_option(
        ApplicationName=app, CloudWatchLoggingOption={"LogStreamARN": stream_arn}))
    assert got == ("InvalidArgumentException",
                   "CurrentApplicationVersionId or ConditionalToken parameter should be provided "
                   f"for application with RuntimeEnvironment: {_RUNTIME}"), (
        f"an add with neither version id nor conditional token drew {got!r}")

    version, arns = _logging_arns(kda, app)
    assert (version, arns) == (1, []), (
        f"after the refusal the application is version {version!r} with {len(arns)} logging "
        "stream(s); the refused add must change nothing")

    added = kda.add_application_cloud_watch_logging_option(
        ApplicationName=app, CloudWatchLoggingOption={"LogStreamARN": stream_arn},
        CurrentApplicationVersionId=1)
    assert added["ApplicationVersionId"] == 2, (
        f"the add with the version id returned version {added['ApplicationVersionId']!r}, "
        "expected 2")
    returned = [o["LogStreamARN"] for o in added["CloudWatchLoggingOptionDescriptions"]]
    assert returned == [stream_arn], (
        f"the add answered {len(returned)} logging stream(s), matching ours: "
        f"{[a == stream_arn for a in returned]!r}")

    version, arns = _logging_arns(kda, app)
    assert (version, arns == [stream_arn]) == (2, True), (
        f"DescribeApplication reads version {version!r} with {len(arns)} logging stream(s), "
        "expected version 2 naming exactly the added stream")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
