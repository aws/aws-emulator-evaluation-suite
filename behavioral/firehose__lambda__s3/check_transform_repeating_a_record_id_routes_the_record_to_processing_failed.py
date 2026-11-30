"""transform-repeating-a-record-id-routes-the-record-to-processing-failed."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transform-repeating-a-record-id-routes-the-record-to-processing-failed"
GROUP = "transformation"
SERVICES = ["firehose", "lambda", "s3"]

# The transform answers twice, under one record id, for every payload carrying the twin prefix.
_HANDLER = '''
import base64


def handler(event, context):
    kept = []
    for item in event["records"]:
        entry = {"recordId": item["recordId"], "result": "Ok", "data": item["data"]}
        kept.append(entry)
        if base64.b64decode(item["data"]).startswith(b"twin-"):
            kept.append(dict(entry))
    return {"records": kept}
'''

_OK_PREFIX = "landed/"
_ERR_PREFIX = "refused/"
_DELIVERY_BUDGET_S = 420.0


@tags(
    "axis:negative-delivery",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A record the transform answers twice under one id is written under the error prefix as
    processing-failed with errorCode Lambda.DuplicatedRecordId and its raw bytes, never delivered.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/data-transformation-failure-handling.html
    Reference: https://docs.aws.amazon.com/firehose/latest/dev/monitoring-with-cloudwatch-logs.html
    """
    s3 = ctx.client("s3")
    fh = ctx.client("firehose")
    bucket = _make_bucket(ctx, s3)
    fn_arn = _make_transform(ctx)
    role_arn = _make_delivery_role(ctx, bucket, fn_arn)
    stream = _make_stream(ctx, fh, bucket, role_arn, fn_arn)

    control = ctx.unique_name("plain-").encode() + b"\n"
    _put_one(fh, stream, control)
    landed = _poll_blob(ctx, s3, bucket, _OK_PREFIX, lambda blob: control in blob)
    assert landed.count(control) == 1, (
        f"the control record should land once under {_OK_PREFIX!r}; got {landed[:300]!r}"
    )

    twin = ctx.unique_name("twin-").encode() + b"\n"
    _put_one(fh, stream, twin)
    err_blob = _poll_blob(ctx, s3, bucket, _ERR_PREFIX, lambda blob: len(blob) > 0)
    docs = [json.loads(line) for line in err_blob.splitlines() if line.strip()]
    assert len(docs) == 1, f"expected one error document, got {len(docs)}: {err_blob[:400]!r}"
    doc = docs[0]
    assert doc.get("errorCode") == "Lambda.DuplicatedRecordId", (
        f"errorCode should be Lambda.DuplicatedRecordId, got {doc.get('errorCode')!r} in {doc!r}"
    )
    assert base64.b64decode(doc["rawData"]) == twin, (
        f"rawData decodes to {base64.b64decode(doc['rawData'])!r}, expected {twin!r}"
    )
    assert str(doc.get("lambdaARN", "")).startswith(fn_arn), (
        f"lambdaARN {doc.get('lambdaARN')!r} does not name the transform function"
    )
    err_keys = _keys(s3, bucket, _ERR_PREFIX)
    assert all(k.startswith(f"{_ERR_PREFIX}processing-failed/") for k in err_keys), (
        f"error objects are not under the processing-failed output type: {err_keys!r}"
    )

    # A later record that lands proves the twin record's outcome is final and the stream still works.
    sentinel = ctx.unique_name("after-").encode() + b"\n"
    _put_one(fh, stream, sentinel)
    landed = _poll_blob(ctx, s3, bucket, _OK_PREFIX, lambda blob: sentinel in blob)
    assert twin not in landed, f"the twin record was delivered as a success: {landed[:300]!r}"
    assert landed.count(control) == 1, f"the control record changed count: {landed[:300]!r}"


def _put_one(fh, stream: str, data: bytes) -> None:
    out = fh.put_record_batch(DeliveryStreamName=stream, Records=[{"Data": data}])
    assert out["FailedPutCount"] == 0, f"ingest refused the record: {out['RequestResponses']!r}"
    assert "RecordId" in out["RequestResponses"][0], f"no RecordId: {out['RequestResponses']!r}"


def _keys(s3, bucket: str, prefix: str) -> list[str]:
    keys: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(keys)


def _poll_blob(ctx, s3, bucket: str, prefix: str, ready) -> bytes:
    """Concatenated bytes under ``prefix`` once ``ready(blob)`` holds; raises at the deadline."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(_DELIVERY_BUDGET_S, left - 60.0 if left else _DELIVERY_BUDGET_S)
    pause = 2.0
    while True:
        blob = b"".join(
            s3.get_object(Bucket=bucket, Key=k)["Body"].read() for k in _keys(s3, bucket, prefix)
        )
        if ready(blob):
            return blob
        if time.monotonic() > deadline:
            raise AssertionError(f"nothing expected arrived under {prefix!r}; saw {blob[:300]!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-fhdr-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if batch:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch}).get("Errors")
                if errors:
                    raise RuntimeError(f"objects left in {bucket}: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _role(ctx, iam, prefix: str, principal: str, policy: dict | None) -> str:
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(
            _teardown(
                lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"),
                "NoSuchEntity",
            )
        )
    return arn


def _make_transform(ctx) -> str:
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    exec_role = _role(ctx, iam, "sim2real-fhdr-fn-", "lambda.amazonaws.com", None)
    name = ctx.unique_name("sim2real-fhdr-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    code = buf.getvalue()
    pause = 2.0
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Handler="index.handler",
                Role=exec_role,
                Code={"ZipFile": code},
                Timeout=30,
                MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    ctx.on_cleanup(
        _teardown(lambda n=name: lam.delete_function(FunctionName=n), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _make_delivery_role(ctx, bucket: str, fn_arn: str) -> str:
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:AbortMultipartUpload", "s3:GetBucketLocation", "s3:GetObject",
                    "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:PutObject",
                ],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["lambda:InvokeFunction", "lambda:GetFunctionConfiguration"],
                "Resource": [fn_arn, f"{fn_arn}:*"],
            },
        ],
    }
    return _role(ctx, ctx.client("iam"), "sim2real-fhdr-fh-", "firehose.amazonaws.com", policy)


def _make_stream(ctx, fh, bucket: str, role_arn: str, fn_arn: str) -> str:
    name = ctx.unique_name("sim2real-fhdr-")
    dest = {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "Prefix": _OK_PREFIX,
        "ErrorOutputPrefix": _ERR_PREFIX + "!{firehose:error-output-type}/",
        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0},
        "ProcessingConfiguration": {
            "Enabled": True,
            "Processors": [
                {
                    "Type": "Lambda",
                    "Parameters": [
                        {"ParameterName": "LambdaArn", "ParameterValue": fn_arn},
                        {"ParameterName": "NumberOfRetries", "ParameterValue": "0"},
                        {"ParameterName": "BufferIntervalInSeconds", "ParameterValue": "0"},
                        {"ParameterName": "BufferSizeInMBs", "ParameterValue": "1"},
                    ],
                }
            ],
        },
    }
    pause = 2.0
    for attempt in range(10):
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=name,
                DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=dest,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # The delivery role is refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    ctx.on_cleanup(lambda n=name: _drop_stream(ctx, fh, n))
    deadline = time.monotonic() + 240.0
    while True:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] == "ACTIVE":
            return name
        assert desc["DeliveryStreamStatus"] == "CREATING", (
            f"stream left CREATING as {desc['DeliveryStreamStatus']!r}"
        )
        assert time.monotonic() < deadline, "stream did not become ACTIVE within 240s"
        time.sleep(2.0)


def _drop_stream(ctx, fh, name: str) -> None:
    """Delete the stream and wait until it is gone, so its role, function and bucket outlive it."""
    try:
        fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    left = ctx.time_left()
    deadline = time.monotonic() + (left - 15.0 if left else 180.0)
    pause = 2.0
    while True:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"delivery stream {name} still present after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
