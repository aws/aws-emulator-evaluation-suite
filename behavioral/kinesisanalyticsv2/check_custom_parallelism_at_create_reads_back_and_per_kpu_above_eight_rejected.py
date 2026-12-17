"""custom-parallelism-at-create-reads-back-and-per-kpu-above-eight-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-parallelism-at-create-reads-back-and-per-kpu-above-eight-rejected"
GROUP = "application-parallelism"
SERVICES = ["kinesisanalyticsv2"]

_RUNTIME = "FLINK-1_20"
_RUN_OPTIONS = {"PropertyGroupId": "kinesis.analytics.flink.run.options",
                "PropertyMap": {"python": "entry.py"}}
# ParallelismPerKPU's documented maximum, a fixed bound rather than an account quota.
_PER_KPU_MAX = 8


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
    bucket = ctx.unique_name("sim2real-kda-par-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_forgiving(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": label})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("entry.py", "print('parallelism fixture')\n")
    s3.put_object(Bucket=bucket, Key="p/code.zip", Body=blob.getvalue())

    role = ctx.unique_name("sim2real-kda-par-role-")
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
            "Resource": f"arn:{partition}:s3:::{bucket}/p/code.zip"}]}))
    code = {"CodeContentType": "ZIPFILE", "CodeContent": {"S3ContentLocation": {
        "BucketARN": f"arn:{partition}:s3:::{bucket}", "FileKey": "p/code.zip"}}}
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


def _config(code: dict, per_kpu: int) -> dict:
    return {
        "ApplicationCodeConfiguration": code,
        "EnvironmentProperties": {"PropertyGroups": [_RUN_OPTIONS]},
        "FlinkApplicationConfiguration": {"ParallelismConfiguration": {
            "ConfigurationType": "CUSTOM", "Parallelism": 3, "ParallelismPerKPU": per_kpu,
            "AutoScalingEnabled": False}},
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CUSTOM ParallelismConfiguration at create reads back as sent, ParallelismPerKPU 8 included;
    ParallelismPerKPU 9 is refused with InvalidArgumentException and creates no application.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/how-scaling.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    label = [{"Key": "sim2real", "Value": CHECK}]
    code, role_arn = _code_and_role(ctx, ctx.client("s3"), ctx.client("iam"), label)

    app = ctx.unique_name("sim2real-kda-par-app-")
    made = _create(
        kda, ApplicationName=app, RuntimeEnvironment=_RUNTIME, ServiceExecutionRole=role_arn,
        ApplicationConfiguration=_config(code, _PER_KPU_MAX), Tags=label,
    )
    ctx.on_cleanup(_forgiving(lambda: _remove_application(kda, app), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kinesisanalytics:{re.escape(ctx.region)}:{ctx.account}:application/"
        + re.escape(app), made["ApplicationARN"]), (
        f"CreateApplication returned ARN of shape {made['ApplicationARN']!r}")

    detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    parallelism = detail["ApplicationConfigurationDescription"][
        "FlinkApplicationConfigurationDescription"]["ParallelismConfigurationDescription"]
    want = {"ConfigurationType": "CUSTOM", "Parallelism": 3, "ParallelismPerKPU": _PER_KPU_MAX,
            "CurrentParallelism": 3, "AutoScalingEnabled": False}
    assert parallelism == want, f"the application's parallelism reads back as {parallelism!r}"

    over = ctx.unique_name("sim2real-kda-par-over-")
    got = _refusal(lambda: kda.create_application(
        ApplicationName=over, RuntimeEnvironment=_RUNTIME, ServiceExecutionRole=role_arn,
        ApplicationConfiguration=_config(code, _PER_KPU_MAX + 1), Tags=label,
    ))
    ctx.on_cleanup(_forgiving(lambda: _remove_application(kda, over), "ResourceNotFoundException"))
    assert got == ("InvalidArgumentException",
                   f"FlinkApplicationParallelismPerKPU provided for the application {over} should "
                   f"be a positive integer and should not be larger than the supported limit "
                   f"{_PER_KPU_MAX}"), f"ParallelismPerKPU {_PER_KPU_MAX + 1} answered {got!r}"

    absent = _refusal(lambda: kda.describe_application(ApplicationName=over))
    assert absent == ("ResourceNotFoundException", f"Application '{over}' does not exist."), (
        f"the refused application describes with {absent!r}, not as absent")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
