"""source-backup-without-a-backup-bucket-rejected-and-with-one-keeps-the-raw-record-apart."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "source-backup-without-a-backup-bucket-rejected-and-with-one-keeps-the-raw-record-apart"
GROUP = "firehose-delivery"
SERVICES = ["firehose", "lambda", "s3"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_UPPERCASE = """
import base64


def handler(event, context):
    out = []
    for rec in event["records"]:
        text = base64.b64decode(rec["data"]).decode()
        out.append({"recordId": rec["recordId"], "result": "Ok",
                    "data": base64.b64encode(text.upper().encode()).decode()})
    return {"records": out}
"""


def _undo(fn, *gone_codes: str):
    """Cleanup calling ``fn``; only the resource's own not-found codes count as done."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3, label: str) -> str:
    bucket = ctx.unique_name(f"sim2real-xsvc-{label}-").lower()
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_undo(lambda b=bucket: _clear_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})
    return bucket


def _writer_role(ctx, iam, buckets: list[str], fn_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-bkp-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected form: {arn!r}"
    )
    resources = [r for b in buckets for r in (f"arn:aws:s3:::{b}", f"arn:aws:s3:::{b}/*")]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": resources,
        }, {
            "Effect": "Allow",
            "Action": ["lambda:InvokeFunction", "lambda:GetFunctionConfiguration"],
            "Resource": [fn_arn, f"{fn_arn}:*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="write", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="write"),
                         "NoSuchEntity"))
    return arn


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until three consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still reappearing after {budget_s} s")
            time.sleep(2)


def _transform_function(ctx, iam, lam, logs) -> str:
    """An uppercasing Firehose transform under a role with no permissions beyond being assumed."""
    role = ctx.unique_name("sim2real-xsvc-bkp-fn-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned a function role ARN of unexpected form: {role_arn!r}"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _UPPERCASE)
    fn = ctx.unique_name("sim2real-xsvc-bkp-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    # A role created moments ago is retried until Lambda can assume it.
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=60, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=fn),
                         "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"function:{re.escape(fn)}", arn), f"unexpected function ARN {arn!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return arn


def _drop_stream(fh, name: str) -> None:
    try:
        fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} still present 240 s after its delete")


def _destination(role_arn: str, fn_arn: str, main: str, backup: str | None) -> dict:
    dest = {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{main}",
        "Prefix": "delivered/",
        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0},
        "CompressionFormat": "UNCOMPRESSED",
        "ProcessingConfiguration": {
            "Enabled": True,
            "Processors": [{"Type": "Lambda", "Parameters": [
                {"ParameterName": "LambdaArn", "ParameterValue": fn_arn},
                {"ParameterName": "BufferSizeInMBs", "ParameterValue": "1"},
                {"ParameterName": "BufferIntervalInSeconds", "ParameterValue": "0"},
            ]}],
        },
        "S3BackupMode": "Enabled",
    }
    if backup is not None:
        dest["S3BackupConfiguration"] = {
            "RoleARN": role_arn,
            "BucketARN": f"arn:aws:s3:::{backup}",
            "Prefix": "source/",
            "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60},
            "CompressionFormat": "UNCOMPRESSED",
        }
    return dest


def _keys(s3, bucket: str) -> list[str]:
    return [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])]


def _one_object(s3, bucket: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        keys = _keys(s3, bucket)
        if keys:
            assert len(keys) == 1, f"expected one object in the bucket, got {keys!r}"
            return keys[0]
        assert time.monotonic() < deadline, f"nothing delivered to the bucket in {budget_s} s"
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "plane:data", "plane:control", "dp:api")
def run(ctx) -> None:
    """S3BackupMode Enabled with no S3BackupConfiguration is refused and no stream exists; with a
    second bucket named, the Lambda-transformed record lands in the destination and the untouched
    source record in the backup bucket, under the backup prefix.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/data-transformation-source-record-backup.html
    """
    s3, iam, fh = ctx.client("s3"), ctx.client("iam"), ctx.client("firehose")
    main = _bucket(ctx, s3, "bkp-main")
    backup = _bucket(ctx, s3, "bkp-src")
    fn_arn = _transform_function(ctx, iam, ctx.client("lambda"), ctx.client("logs"))
    role_arn = _writer_role(ctx, iam, [main, backup], fn_arn)
    name = ctx.unique_name("sim2real-xsvc-bkp-")

    # A stream AWS wrongly accepts is still removed; the teardown waits until it is gone.
    ctx.on_cleanup(lambda: _drop_stream(fh, name))
    got = _refusal(lambda: fh.create_delivery_stream(
        DeliveryStreamName=name, DeliveryStreamType="DirectPut",
        ExtendedS3DestinationConfiguration=_destination(role_arn, fn_arn, main, None), Tags=_TAGS))
    assert got == (
        "InvalidArgumentException",
        "S3 backup destination configuration is required when enabling S3 backup.",
    ), f"refusal was {got!r}"

    missing = _refusal(lambda: fh.describe_delivery_stream(DeliveryStreamName=name))
    assert missing[0] == "ResourceNotFoundException", f"refused stream readable: {missing!r}"

    # The new role is retried on its first use until IAM has propagated it to Firehose.
    for attempt in range(10):
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=_destination(role_arn, fn_arn, main, backup),
                Tags=_TAGS)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    deadline = time.monotonic() + 300
    while True:
        status = fh.describe_delivery_stream(DeliveryStreamName=name)[
            "DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if status == "ACTIVE":
            break
        assert status == "CREATING", f"stream reached {status!r}, expected ACTIVE"
        assert time.monotonic() < deadline, "stream not ACTIVE within 300 s"
        time.sleep(2)
    stored = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"][
        "Destinations"][0]["ExtendedS3DestinationDescription"]
    assert stored["S3BackupMode"] == "Enabled", f"S3BackupMode {stored['S3BackupMode']!r}"
    assert stored["S3BackupDescription"]["BucketARN"] == f"arn:aws:s3:::{backup}", (
        f"backup bucket stored as {stored['S3BackupDescription']['BucketARN']!r}"
    )

    body = f"source record {CHECK}"
    fh.put_record(DeliveryStreamName=name, Record={"Data": body.encode()})

    left = ctx.time_left()
    budget = 300.0 if left is None else max(30.0, min(300.0, left - 120))
    main_key = _one_object(s3, main, budget)
    backup_key = _one_object(s3, backup, budget)
    assert re.fullmatch(rf"delivered/\d{{4}}/\d\d/\d\d/\d\d/{re.escape(name)}-\d+-.+", main_key), (
        f"destination key {main_key!r} is not delivered/YYYY/MM/DD/HH/<stream>-..."
    )
    assert re.fullmatch(rf"source/\d{{4}}/\d\d/\d\d/\d\d/{re.escape(name)}-\d+-.+", backup_key), (
        f"backup key {backup_key!r} is not source/YYYY/MM/DD/HH/<stream>-..."
    )
    delivered = s3.get_object(Bucket=main, Key=main_key)["Body"].read().decode()
    raw = s3.get_object(Bucket=backup, Key=backup_key)["Body"].read().decode()
    assert delivered == body.upper(), f"destination holds {delivered!r}, expected {body.upper()!r}"
    assert raw == body, f"backup holds {raw!r}, expected the untouched source record {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
