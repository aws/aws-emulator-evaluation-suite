"""lambda-processor-retry-count-set-at-create-and-overridden-by-update."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-processor-retry-count-set-at-create-and-overridden-by-update"
GROUP = "data-transformation"
SERVICES = ["firehose"]

_TAG = {"Key": "sim2real", "Value": CHECK}

_TRANSFORM = '''
import base64


def handler(event, context):
    out = []
    for rec in event["records"]:
        text = base64.b64decode(rec["data"]).decode("utf-8")
        body = base64.b64encode(text.upper().encode("utf-8")).decode("ascii")
        out.append({"recordId": rec["recordId"], "result": "Ok", "data": body})
    return {"records": out}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _role(ctx, iam, prefix: str, principal: str, policy: dict | None) -> str:
    role = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=role, PolicyName="inline", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-fhretry-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    return bucket


def _transform_function(ctx, role_arn: str) -> str:
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-fhretry-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _TRANSFORM)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=30, Tags={_TAG["Key"]: _TAG["Value"]},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _drop_stream(fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name} still described 240 s after its delete")


def _processing(fn_arn: str, retries: str) -> dict:
    return {"Enabled": True, "Processors": [{"Type": "Lambda", "Parameters": [
        {"ParameterName": "LambdaArn", "ParameterValue": fn_arn},
        {"ParameterName": "NumberOfRetries", "ParameterValue": retries},
    ]}]}


def _params(desc: dict) -> dict:
    ext = desc["Destinations"][0]["ExtendedS3DestinationDescription"]
    procs = ext["ProcessingConfiguration"]["Processors"]
    assert len(procs) == 1, f"expected one processor, described {procs!r}"
    return {p["ParameterName"]: p["ParameterValue"] for p in procs[0]["Parameters"]}


def _poll(fh, name: str, ready, what: str) -> dict:
    deadline = time.monotonic() + 300
    last = None
    while time.monotonic() < deadline:
        last = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if ready(last):
            return last
        time.sleep(2)
    raise AssertionError(f"{what} not reached within 300 s; last description {last!r}")


def _delivered(s3, bucket: str, budget_s: float) -> list[bytes]:
    """Bodies of the objects under out/, polled until at least one lands."""
    deadline = time.monotonic() + budget_s
    while True:
        keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Prefix="out/") for o in page.get("Contents", [])]
        if keys:
            return [s3.get_object(Bucket=bucket, Key=k)["Body"].read() for k in keys]
        if time.monotonic() > deadline:
            raise AssertionError(f"no object under out/ within {budget_s:.0f} s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A Lambda processor's NumberOfRetries set at create is described as given, UpdateDestination
    overrides it while keeping the function, and records still arrive transformed in S3.
    """
    fh = ctx.client("firehose")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = _bucket(ctx, s3)
    fn_role = _role(ctx, iam, "sim2real-fhretry-fnrole-", "lambda.amazonaws.com", None)
    fn_arn = _transform_function(ctx, fn_role)
    stream_role = _role(ctx, iam, "sim2real-fhretry-role-", "firehose.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation",
                        "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow",
             "Action": ["lambda:InvokeFunction", "lambda:GetFunctionConfiguration"],
             "Resource": [fn_arn, f"{fn_arn}:*"]},
        ],
    })
    name = ctx.unique_name("sim2real-fhretry-")
    config = {
        "RoleARN": stream_role, "BucketARN": f"arn:aws:s3:::{bucket}",
        "Prefix": "out/", "ErrorOutputPrefix": "err/",
        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60},
        "ProcessingConfiguration": _processing(fn_arn, "1"),
    }
    for attempt in range(10):
        try:
            fh.create_delivery_stream(DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                                      ExtendedS3DestinationConfiguration=config, Tags=[_TAG])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "assume" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _drop_stream(fh, name), "ResourceNotFoundException"))

    created = _poll(fh, name, lambda d: d["DeliveryStreamStatus"] == "ACTIVE", "stream ACTIVE")
    first = _params(created)
    assert first.get("NumberOfRetries") == "1", f"created processor parameters {first!r}"
    assert first.get("LambdaArn") == fn_arn, f"created processor names {first.get('LambdaArn')!r}"

    fh.update_destination(
        DeliveryStreamName=name, CurrentDeliveryStreamVersionId=created["VersionId"],
        DestinationId=created["Destinations"][0]["DestinationId"],
        ExtendedS3DestinationUpdate={"ProcessingConfiguration": _processing(fn_arn, "0")},
    )
    next_version = str(int(created["VersionId"]) + 1)
    updated = _poll(
        fh, name,
        lambda d: d["VersionId"] == next_version and d["DeliveryStreamStatus"] == "ACTIVE",
        f"VersionId {next_version}",
    )
    second = _params(updated)
    assert second.get("NumberOfRetries") == "0", f"updated processor parameters {second!r}"
    assert second.get("LambdaArn") == fn_arn, f"updated processor names {second.get('LambdaArn')!r}"
    prefix = updated["Destinations"][0]["ExtendedS3DestinationDescription"].get("Prefix")
    assert prefix == "out/", f"the processing update changed the prefix to {prefix!r}"

    record = f"retry-override-{name}\n"
    fh.put_record(DeliveryStreamName=name, Record={"Data": record.encode("utf-8")})
    bodies = _delivered(s3, bucket, budget_s=min(420.0, max(60.0, (ctx.time_left() or 900.0) - 300)))
    joined = b"".join(bodies).decode("utf-8")
    assert joined == record.upper(), (
        f"S3 holds {joined!r}; expected the record transformed once to {record.upper()!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
