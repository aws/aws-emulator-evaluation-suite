"""query-partition-key-in-prefix-without-dynamic-partitioning-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-partition-key-in-prefix-without-dynamic-partitioning-rejected"
GROUP = "firehose-delivery"
SERVICES = ["firehose", "s3"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_KEYED_PREFIX = "tenants/!{partitionKeyFromQuery:tenant}/"


def _undo(fn, *gone_codes: str):
    """Cleanup calling ``fn``; only the resource's own not-found codes count as done."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refused(fn) -> tuple[str, str]:
    """(code, message) the call is refused with; an accepted call raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _owned_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-xsvc-dpk-").lower()
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_undo(lambda b=bucket: _purge(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})
    return bucket


def _stream_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-dpk-role-")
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
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"),
                         "NoSuchEntity"))
    return arn


def _gone(fh, name: str) -> None:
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


def _config(role_arn: str, bucket: str, partitioned: bool) -> dict:
    dest = {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "Prefix": _KEYED_PREFIX,
        "ErrorOutputPrefix": "failed/!{firehose:error-output-type}/",
        "BufferingHints": {"SizeInMBs": 64, "IntervalInSeconds": 60},
        "CompressionFormat": "UNCOMPRESSED",
    }
    if partitioned:
        dest["DynamicPartitioningConfiguration"] = {"Enabled": True}
        dest["ProcessingConfiguration"] = {
            "Enabled": True,
            "Processors": [{"Type": "MetadataExtraction", "Parameters": [
                {"ParameterName": "MetadataExtractionQuery", "ParameterValue": "{tenant: .tenant}"},
                {"ParameterName": "JsonParsingEngine", "ParameterValue": "JQ-1.6"},
            ]}],
        }
    return dest


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A Prefix naming !{partitionKeyFromQuery:...} is refused while dynamic partitioning is off
    and no stream is left; the same request with partitioning on delivers under the jq-keyed folder.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/s3-prefixes.html
    """
    s3, iam, fh = ctx.client("s3"), ctx.client("iam"), ctx.client("firehose")
    bucket = _owned_bucket(ctx, s3)
    role_arn = _stream_role(ctx, iam, bucket)
    name = ctx.unique_name("sim2real-xsvc-dpk-")
    # Registered before the refused create, so a stream wrongly accepted is still removed.
    ctx.on_cleanup(lambda: _gone(fh, name))

    got = _refused(lambda: fh.create_delivery_stream(
        DeliveryStreamName=name, DeliveryStreamType="DirectPut",
        ExtendedS3DestinationConfiguration=_config(role_arn, bucket, False), Tags=_TAGS))
    assert got == (
        "InvalidArgumentException",
        "Dynamic Partitioning Namespaces can only be part of a prefix expression when Dynamic"
        " Partitioning is enabled.",
    ), f"refusal was {got!r}"
    absent = _refused(lambda: fh.describe_delivery_stream(DeliveryStreamName=name))
    assert absent[0] == "ResourceNotFoundException", f"refused stream is readable: {absent!r}"

    # The new role is retried on its first use until IAM has propagated it to Firehose.
    for attempt in range(10):
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=_config(role_arn, bucket, True), Tags=_TAGS)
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

    tenant = "acme"
    record = json.dumps({"tenant": tenant, "check": CHECK})
    fh.put_record(DeliveryStreamName=name, Record={"Data": record.encode()})

    left = ctx.time_left()
    budget = 300.0 if left is None else max(30.0, min(300.0, left - 120))
    deadline = time.monotonic() + budget
    while True:
        keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                for o in page.get("Contents", [])]
        if keys:
            break
        assert time.monotonic() < deadline, f"nothing delivered to the bucket in {budget} s"
        time.sleep(2)
    assert len(keys) == 1, f"expected one delivered object, got {keys!r}"
    assert re.fullmatch(rf"tenants/{tenant}/{re.escape(name)}-\d+-.+", keys[0]), (
        f"key {keys[0]!r} is not tenants/{tenant}/<stream>-...: the query key was not substituted"
    )
    body = s3.get_object(Bucket=bucket, Key=keys[0])["Body"].read().decode()
    assert body == record, f"delivered body {body!r} != the record sent {record!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
