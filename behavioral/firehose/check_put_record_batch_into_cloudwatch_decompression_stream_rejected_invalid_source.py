"""put-record-batch-into-cloudwatch-decompression-stream-rejected-invalid-source."""
from __future__ import annotations

import base64
import binascii
import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-batch-into-cloudwatch-decompression-stream-rejected-invalid-source"
GROUP = "data-plane"
SERVICES = ["firehose"]

_TAG = [{"Key": "sim2real", "Value": "fh-batch-invalid-source"}]
_BATCH = 3
_MIN_ID_LEN = 64


def _is_record_id(value) -> bool:
    """True when ``value`` is a long string of padded standard base64, the form of a RecordId."""
    if not isinstance(value, str) or len(value) < _MIN_ID_LEN:
        return False
    try:
        base64.b64decode(value, validate=True)
    except binascii.Error:
        return False
    return True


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an acceptance raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the batch to be refused, but it was accepted: {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object under ``bucket`` and then the bucket itself."""
    try:
        while True:
            listed = s3.list_objects_v2(Bucket=bucket)
            keys = [{"Key": o["Key"]} for o in listed.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
            if not listed.get("IsTruncated"):
                break
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_stream(fh, name: str) -> None:
    """Delete the stream and wait until it is gone, so its role and bucket outlive it."""
    deadline = time.monotonic() + 600.0
    requested = False
    pause = 2.0
    while True:
        try:
            if not requested:
                fh.delete_delivery_stream(DeliveryStreamName=name)
                requested = True
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name!r} was still present after 600 s of deletion")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _open_stream(fh, name: str, destination: dict) -> None:
    """Create a DirectPut stream; a just-made role reads as InvalidArgumentException until it propagates."""
    pause = 2.0
    for attempt in range(10):
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=name,
                DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=destination,
                Tags=_TAG,
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.6, 20.0)


def _wait_active(fh, name: str) -> dict:
    deadline = time.monotonic() + 240.0
    status = None
    while time.monotonic() < deadline:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        status = desc["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return desc
        time.sleep(2.0)
    raise AssertionError(f"stream {name!r} did not reach ACTIVE; last status {status!r}")


def _keys(s3, bucket: str, prefix: str) -> list[str]:
    found: list[str] = []
    token = None
    while True:
        kwargs = {"Bucket": bucket, "Prefix": prefix}
        if token:
            kwargs["ContinuationToken"] = token
        page = s3.list_objects_v2(**kwargs)
        found.extend(o["Key"] for o in page.get("Contents", []))
        if not page.get("IsTruncated"):
            return found
        token = page["NextContinuationToken"]


def _envelope(ctx, group: str, marker: str) -> bytes:
    """A gzip-compressed CloudWatch Logs DATA_MESSAGE carrying ``marker`` as its one event."""
    body = {
        "messageType": "DATA_MESSAGE",
        "owner": ctx.account,
        "logGroup": group,
        "logStream": "stream-a",
        "subscriptionFilters": ["filter-a"],
        "logEvents": [{"id": "1" * 56, "timestamp": int(time.time() * 1000), "message": marker}],
    }
    return gzip.compress(json.dumps(body).encode("utf-8"))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRecordBatch into a stream with CloudWatch Logs decompression refuses the whole batch with
    InvalidSourceException and stores none of it, while a twin stream without the processors
    accepts the identical batch and delivers every record to S3.
    """
    fh = ctx.client("firehose")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-fhbis-")
    role = ctx.unique_name("sim2real-fhbis-role-")
    gated = ctx.unique_name("sim2real-fhbis-cwl-")
    plain = ctx.unique_name("sim2real-fhbis-raw-")

    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Description="sim2real firehose delivery role", Tags=_TAG,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="deliver",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                                      "s3:AbortMultipartUpload", "s3:GetObject",
                                      "s3:ListBucketMultipartUploads"],
                           "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="deliver"), "NoSuchEntity"
    ))

    def destination(prefix: str, processing: dict) -> dict:
        return {
            "RoleARN": role_arn,
            "BucketARN": f"arn:aws:s3:::{bucket}",
            "Prefix": f"{prefix}/",
            "ErrorOutputPrefix": f"{prefix}-errors/",
            "BufferingHints": {"IntervalInSeconds": 0, "SizeInMBs": 1},
            "CompressionFormat": "UNCOMPRESSED",
            "ProcessingConfiguration": processing,
        }

    cwl_processing = {
        "Enabled": True,
        "Processors": [
            {"Type": "Decompression",
             "Parameters": [{"ParameterName": "CompressionFormat", "ParameterValue": "GZIP"}]},
            {"Type": "CloudWatchLogProcessing",
             "Parameters": [{"ParameterName": "DataMessageExtraction", "ParameterValue": "true"}]},
        ],
    }
    _open_stream(fh, gated, destination("gated", cwl_processing))
    ctx.on_cleanup(lambda n=gated: _drop_stream(fh, n))
    _open_stream(fh, plain, destination("plain", {"Enabled": False}))
    ctx.on_cleanup(lambda n=plain: _drop_stream(fh, n))

    gated_desc = _wait_active(fh, gated)
    _wait_active(fh, plain)
    kinds = [p["Type"] for p in gated_desc["Destinations"][0]["ExtendedS3DestinationDescription"]
             ["ProcessingConfiguration"]["Processors"]]
    assert kinds == ["Decompression", "CloudWatchLogProcessing"], (
        f"the gated stream describes processors {kinds!r}, expected Decompression then "
        f"CloudWatchLogProcessing"
    )

    markers = [ctx.unique_name(f"sim2real-batch-{i}-") for i in range(_BATCH)]
    records = [{"Data": _envelope(ctx, f"/sim2real/{gated}", m)} for m in markers]

    code, message = _refusal(
        lambda: fh.put_record_batch(DeliveryStreamName=gated, Records=records)
    )
    expected = (
        f"Put to Firehose failed for AccountId: {ctx.account}, FirehoseName: {gated} "
        "because the request is not originating from CloudWatch."
    )
    assert (code, message) == ("InvalidSourceException", expected), (
        f"PutRecordBatch into the decompression stream answered {(code, message)!r}, expected "
        f"{('InvalidSourceException', expected)!r}"
    )

    accepted = fh.put_record_batch(DeliveryStreamName=plain, Records=records)
    assert accepted["FailedPutCount"] == 0, (
        f"the twin stream without processors failed {accepted['FailedPutCount']!r} of "
        f"{_BATCH} records: {accepted['RequestResponses']!r}"
    )
    ids = [r.get("RecordId") for r in accepted["RequestResponses"]]
    malformed = [
        (type(i).__name__, len(i) if isinstance(i, str) else None)
        for i in ids if not _is_record_id(i)
    ]
    assert len(ids) == _BATCH and not malformed and len(set(ids)) == _BATCH, (
        f"the twin stream returned {len(ids)} entries with {len(set(map(str, ids)))} distinct "
        f"record ids; malformed (type, length): {malformed!r}; expected {_BATCH} distinct "
        f"base64 ids of at least {_MIN_ID_LEN} characters"
    )

    # The twin stores the records as sent, so its objects are concatenated gzip members.
    text = ""
    deadline = time.monotonic() + 300.0
    while True:
        raw = b"".join(
            s3.get_object(Bucket=bucket, Key=k)["Body"].read()
            for k in sorted(_keys(s3, bucket, "plain/"))
        )
        text = gzip.decompress(raw).decode("utf-8") if raw else ""
        if all(m in text for m in markers):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the twin stream delivered {len(raw)} bytes holding "
                f"{sum(m in text for m in markers)} of the {_BATCH} accepted records in 300 s"
            )
        time.sleep(2.0)
    counts = [text.count(m) for m in markers]
    assert counts == [1] * _BATCH, (
        f"each accepted record should be delivered once; marker counts were {counts!r}"
    )

    # The twin has delivered, so the refused batch had the same window to land and did not.
    stored = _keys(s3, bucket, "gated")
    assert stored == [], (
        f"the stream that refused the batch wrote {len(stored)} object(s) under its prefixes: "
        f"{stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
