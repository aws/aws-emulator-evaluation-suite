"""transform-response-over-six-mb-routes-records-to-processing-failed."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transform-response-over-six-mb-routes-records-to-processing-failed"
GROUP = "transformation"
SERVICES = ["firehose", "lambda", "s3"]

# Each record asks for a transformed payload of its own size, so one function serves both twins.
_INFLATER = '''
import base64
import json


def handler(event, context):
    replies = []
    for rec in event["records"]:
        size = json.loads(base64.b64decode(rec["data"]))["inflate"]
        replies.append({
            "recordId": rec["recordId"],
            "result": "Ok",
            "data": base64.b64encode(b"x" * size).decode(),
        })
    return {"records": replies}
'''

# Lambda caps a synchronous response at 6 MB; base64 turns 4.5 MB into about 6.0 MB, 4.9 MB
# into about 6.5 MB.
_UNDER = 4_500_000
_OVER = 4_900_000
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


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-xsvc-fhsz-").lower()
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
    name = ctx.unique_name("sim2real-xsvc-fhsz-")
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
    name = ctx.unique_name("sim2real-xsvc-fhsz-")
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("inflater.py", _INFLATER)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="inflater.handler", Role=role,
                Code={"ZipFile": archive.getvalue()}, Timeout=60, MemorySize=512,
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


def _destination(role: str, bucket: str, fn_arn: str, label: str) -> dict:
    return {
        "RoleARN": role,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "Prefix": f"{label}/ok/",
        "ErrorOutputPrefix": label + "/" + _FAILED_PREFIX,
        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0},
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


def _objects(s3, bucket: str, prefix: str) -> dict[str, bytes]:
    found: dict[str, bytes] = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for o in page.get("Contents", []):
            found[o["Key"]] = s3.get_object(Bucket=bucket, Key=o["Key"])["Body"].read()
    return found


@tags(
    "axis:negative-delivery",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A transform whose response exceeds Lambda's 6 MB payload limit sends its record to
    processing-failed as Lambda.FunctionError; a twin just under the limit delivers its output.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/data-transformation.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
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

    streams = {}
    for label in ("under", "over"):
        name = ctx.unique_name("sim2real-xsvc-fhsz-")
        ctx.on_cleanup(_delete_stream(fh, name))
        for attempt in range(10):
            try:
                fh.create_delivery_stream(
                    DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                    ExtendedS3DestinationConfiguration=_destination(role, bucket, fn_arn, label),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
                break
            except ClientError as exc:
                # Firehose refuses a delivery role it cannot assume yet; IAM propagation clears it.
                if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                    raise
                time.sleep(min(2.0 * 2 ** attempt, 20.0))
        streams[label] = name

    stop = time.monotonic() + 240.0
    for name in streams.values():
        while True:
            status = fh.describe_delivery_stream(DeliveryStreamName=name)[
                "DeliveryStreamDescription"]["DeliveryStreamStatus"]
            if status == "ACTIVE":
                break
            assert status == "CREATING", f"a transforming stream went {status!r}"
            assert time.monotonic() < stop, "a transforming stream never became ACTIVE"
            time.sleep(2.0)

    asks = {"under": _UNDER, "over": _OVER}
    sent = {}
    for label, size in asks.items():
        sent[label] = (json.dumps({"inflate": size, "tag": ctx.unique_name(label)}) + "\n").encode()
        out = fh.put_record_batch(DeliveryStreamName=streams[label], Records=[{"Data": sent[label]}])
        assert out["FailedPutCount"] == 0, f"ingest refused a record: {out['RequestResponses']!r}"

    stop = time.monotonic() + min(420.0, max((ctx.time_left() or 900.0) - 120.0, 60.0))
    pause = 2.0
    while True:
        landed = _objects(s3, bucket, "under/ok/")
        failed = _objects(s3, bucket, "over/failed/")
        if landed and failed:
            break
        assert time.monotonic() < stop, (
            f"under-limit keys {sorted(landed)!r}, over-limit error keys {sorted(failed)!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)

    bodies = list(landed.values())
    assert len(bodies) == 1 and bodies[0] == b"x" * _UNDER, (
        f"the under-limit output should land as {_UNDER} bytes; got sizes {[len(b) for b in bodies]}")
    assert _objects(s3, bucket, "under/failed/") == {}, "the under-limit record was refused"
    (bad_key,) = failed
    assert bad_key.startswith("over/failed/processing-failed/"), (
        f"the over-limit record was written to {bad_key!r}")
    docs = [json.loads(ln) for ln in failed[bad_key].splitlines() if ln.strip()]
    assert len(docs) == 1, f"expected one error document, got {len(docs)}"
    verdict = (docs[0].get("errorCode"), docs[0].get("errorMessage"))
    assert verdict == (
        "Lambda.FunctionError",
        "The Lambda function was successfully invoked but it returned an error result.",
    ), f"the error document reported {verdict!r}"
    assert base64.b64decode(docs[0]["rawData"]) == sent["over"], (
        "rawData does not hold the over-limit source record")
    assert str(docs[0].get("lambdaARN", "")).startswith(fn_arn), (
        "the error document does not name the transform function")
    assert _objects(s3, bucket, "over/ok/") == {}, "the over-limit output was delivered"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
