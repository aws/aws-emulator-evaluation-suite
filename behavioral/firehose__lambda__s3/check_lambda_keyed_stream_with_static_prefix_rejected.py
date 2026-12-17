"""lambda-keyed-stream-with-static-prefix-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-keyed-stream-with-static-prefix-rejected"
GROUP = "dynamic-partitioning"
SERVICES = ["firehose", "lambda", "s3"]

# Each record names its own partition keys; the function hands them back as record metadata.
_KEYER = '''
import base64
import json


def handler(event, context):
    replies = []
    for rec in event["records"]:
        doc = json.loads(base64.b64decode(rec["data"]))
        replies.append({
            "recordId": rec["recordId"],
            "result": "Ok",
            "data": rec["data"],
            "metadata": {"partitionKeys": doc["keys"]},
        })
    return {"records": replies}
'''

_GOOD_PREFIX = "by-lambda/tenant=!{partitionKeyFromLambda:tenant}/"
_BAD_PREFIX = "by-lambda/all-tenants/"
_FAILED_PREFIX = "failed/!{firehose:error-output-type}/"


def _gone_ok(undo, *absent_codes):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-xsvc-fhsp-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def purge() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if doomed:
                    left = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
                    if left:
                        raise RuntimeError(f"could not empty the bucket: {left[:2]!r}")
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(purge)
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _make_role(ctx, iam, principal: str, statements: list) -> str:
    name = ctx.unique_name("sim2real-xsvc-fhsp-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="access", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_gone_ok(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="access"), "NoSuchEntity"))
    return arn


def _drop_log_group(logs, group: str) -> None:
    """Delete ``group`` until three reads in a row find it absent; a late flush can recreate it."""
    misses = 0
    stop = time.monotonic() + 60.0
    while misses < 3:
        present = any(g["logGroupName"] == group for g in
                      logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"])
        if present:
            misses = 0
            _gone_ok(lambda: logs.delete_log_group(logGroupName=group),
                     "ResourceNotFoundException")()
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {group} kept reappearing")
            time.sleep(2.0)


def _make_function(ctx, iam, lam, logs) -> str:
    role = _make_role(ctx, iam, "lambda.amazonaws.com", [])
    name = ctx.unique_name("sim2real-xsvc-fhsp-")
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("keyer.py", _KEYER)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="keyer.handler", Role=role,
                Code={"ZipFile": archive.getvalue()}, Timeout=60, MemorySize=128,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda cannot assume a just-created role until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _destination(role: str, bucket: str, fn_arn: str, prefix: str) -> dict:
    return {
        "RoleARN": role,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "Prefix": prefix,
        "ErrorOutputPrefix": _FAILED_PREFIX,
        "BufferingHints": {"SizeInMBs": 64, "IntervalInSeconds": 60},
        "DynamicPartitioningConfiguration": {"Enabled": True},
        "ProcessingConfiguration": {"Enabled": True, "Processors": [{
            "Type": "Lambda",
            "Parameters": [
                {"ParameterName": "LambdaArn", "ParameterValue": fn_arn},
                {"ParameterName": "NumberOfRetries", "ParameterValue": "0"},
                {"ParameterName": "BufferSizeInMBs", "ParameterValue": "1"},
                {"ParameterName": "BufferIntervalInSeconds", "ParameterValue": "0"},
            ],
        }]},
    }


def _delete_stream(fh, name: str):
    """Delete the stream and wait until it is gone, so its role, function and bucket outlive it."""

    def call() -> None:
        try:
            fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        stop = time.monotonic() + 200.0
        while True:
            try:
                fh.describe_delivery_stream(DeliveryStreamName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > stop:
                raise AssertionError(f"delivery stream {name} still listed after its delete")
            time.sleep(2.0)

    return call


def _stream_names(fh) -> set[str]:
    names: set[str] = set()
    start = None
    for _ in range(50):
        kw = {"Limit": 100}
        if start:
            kw["ExclusiveStartDeliveryStreamName"] = start
        page = fh.list_delivery_streams(**kw)
        names.update(page["DeliveryStreamNames"])
        if not page["HasMoreDeliveryStreams"] or not page["DeliveryStreamNames"]:
            return names
        start = page["DeliveryStreamNames"][-1]
    raise AssertionError("ListDeliveryStreams kept reporting more pages")


def _objects(s3, bucket: str, prefix: str) -> dict[str, bytes]:
    found: dict[str, bytes] = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for o in page.get("Contents", []):
            found[o["Key"]] = s3.get_object(Bucket=bucket, Key=o["Key"])["Body"].read()
    return found


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A partitioned stream whose Lambda returns the keys refuses a prefix with no key expression,
    while the partitionKeyFromLambda twin delivers each record under its function-returned key.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/dynamic-partitioning-s3bucketprefix.html
    Reference: https://docs.aws.amazon.com/firehose/latest/dev/dynamic-partitioning-partitioning-keys.html
    """
    s3, fh, iam = ctx.client("s3"), ctx.client("firehose"), ctx.client("iam")
    bucket = _make_bucket(ctx, s3)
    fn_arn = _make_function(ctx, iam, ctx.client("lambda"), ctx.client("logs"))
    role = _make_role(ctx, iam, "firehose.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["s3:AbortMultipartUpload", "s3:GetBucketLocation", "s3:GetObject",
                    "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:PutObject"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["lambda:InvokeFunction", "lambda:GetFunctionConfiguration"],
         "Resource": [fn_arn, f"{fn_arn}:*"]},
    ])

    keyed = ctx.unique_name("sim2real-xsvc-fhsp-")
    ctx.on_cleanup(_delete_stream(fh, keyed))
    for attempt in range(10):
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=keyed, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=_destination(role, bucket, fn_arn, _GOOD_PREFIX),
                Tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # Firehose refuses a delivery role it cannot assume yet; IAM propagation clears it.
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))

    refused = ctx.unique_name("sim2real-xsvc-fhsp-")
    ctx.on_cleanup(_delete_stream(fh, refused))
    got = _refusal(lambda: fh.create_delivery_stream(
        DeliveryStreamName=refused, DeliveryStreamType="DirectPut",
        ExtendedS3DestinationConfiguration=_destination(role, bucket, fn_arn, _BAD_PREFIX),
        Tags=[{"Key": "sim2real", "Value": CHECK}]))
    assert got == (
        "InvalidArgumentException",
        "S3 Prefix should contain Dynamic Partitioning namespaces when Dynamic Partitioning "
        "is enabled",
    ), f"a partitioned stream with a prefix of no key expression was answered {got!r}"

    stop = time.monotonic() + 240.0
    while True:
        status = fh.describe_delivery_stream(DeliveryStreamName=keyed)[
            "DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if status == "ACTIVE":
            break
        assert status == "CREATING", f"the partitionKeyFromLambda stream went {status!r}"
        assert time.monotonic() < stop, "the partitionKeyFromLambda stream never became ACTIVE"
        time.sleep(2.0)
    listed = _stream_names(fh)
    assert keyed in listed, "the accepted stream is missing from ListDeliveryStreams"
    assert refused not in listed, "the refused stream was created anyway"

    sent = [("east", 0), ("east", 1), ("west", 2)]
    out = fh.put_record_batch(DeliveryStreamName=keyed, Records=[
        {"Data": (json.dumps({"keys": {"tenant": t}, "seq": n}) + "\n").encode()} for t, n in sent])
    assert out["FailedPutCount"] == 0, f"ingest refused records: {out['RequestResponses']!r}"

    stop = time.monotonic() + min(420.0, max((ctx.time_left() or 900.0) - 120.0, 60.0))
    pause = 2.0
    while True:
        delivered = _objects(s3, bucket, "by-lambda/")
        lines = [ln for body in delivered.values() for ln in body.splitlines() if ln.strip()]
        if len(lines) >= len(sent):
            break
        assert time.monotonic() < stop, f"only {len(lines)} of 3 records were delivered"
        time.sleep(pause)
        pause = min(pause * 2, 15.0)

    by_tenant: dict[str, list[int]] = {}
    for key, body in delivered.items():
        folder = key.split("/")[1]
        for ln in body.splitlines():
            if ln.strip():
                by_tenant.setdefault(folder, []).append(json.loads(ln)["seq"])
    assert {k: sorted(v) for k, v in by_tenant.items()} == {
        "tenant=east": [0, 1], "tenant=west": [2]}, (
        f"records were not grouped by their function-returned tenant: {by_tenant!r}")
    assert _objects(s3, bucket, "failed/") == {}, "a record was routed to the error prefix"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
