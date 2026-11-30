"""kinesis-source-delivers-kpl-aggregated-user-records-de-aggregated."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-source-delivers-kpl-aggregated-user-records-de-aggregated"
GROUP = "kinesis-source"
SERVICES = ['firehose', 'kinesis', 's3']

# timing:real-time — buffer: 60 s https://docs.aws.amazon.com/firehose/latest/dev/buffering-hints.html
@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "concern:representation",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A KPL-aggregated record put to the source stream lands in S3 as its three user records,
    de-aggregated, with no aggregation magic bytes or protobuf framing left in the object.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/kpl-with-firehose.html
    """
    fh = ctx.client("firehose")
    s3 = ctx.client("s3")
    kin = ctx.client("kinesis")
    src = _stream(ctx)
    bucket = ctx.unique_name("sim2real-xsvc-kpl-")
    s3.create_bucket(Bucket=bucket, **_bucket_location(ctx))
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    role = _service_role(ctx, "firehose.amazonaws.com", [
        {"Effect": "Allow", "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                                       "kinesis:GetRecords", "kinesis:GetShardIterator",
                                       "kinesis:ListShards"], "Resource": src["arn"]},
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                                       "s3:AbortMultipartUpload", "s3:GetObject"],
         "Resource": [f"arn:{_partition(ctx)}:s3:::{bucket}", f"arn:{_partition(ctx)}:s3:::{bucket}/*"]},
    ])
    name = ctx.unique_name("sim2real-xsvc-fh-")
    _poll(lambda: _create_delivery_stream(fh, name, src["arn"], role["arn"], bucket, ctx),
          lambda r: r, timeout_s=120, interval_s=5, what="CreateDeliveryStream accepts the fresh role")
    ctx.on_cleanup(lambda: _delete_delivery_stream_and_wait(fh, name))
    _poll(lambda: fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]["DeliveryStreamStatus"],
          lambda s: s == "ACTIVE", timeout_s=300, interval_s=5, what=f"delivery stream {name} ACTIVE")
    users = [b"user-one\n", b"user-two\n", b"user-three\n"]
    # Firehose reads from LATEST, so put again every 30 s until a delivery shows the stream was
    # being read, and look for the delivered object every 2 s in between.
    deadline = time.monotonic() + 420
    next_put = time.monotonic()
    body = b""
    while time.monotonic() < deadline and not body:
        if time.monotonic() >= next_put:
            kin.put_record(StreamName=src["name"], PartitionKey="u1",
                           Data=_aggregate(["u1", "u2", "u3"], users))
            next_put = time.monotonic() + 30
        time.sleep(2)
        body = _objects(s3, bucket)
    assert body, f"nothing reached bucket {bucket} within the delivery window"
    assert not body.startswith(_MAGIC), f"the object holds the aggregated record verbatim: {body[:80]!r}"
    assert body.startswith(b"".join(users)), f"the object does not start with the three user records: {body[:120]!r}"


_MAGIC = b"\xf3\x89\x9a\xc2"


def _varint(n: int) -> bytes:
    out = b""
    while True:
        low, n = n & 0x7F, n >> 7
        if n:
            out += bytes([low | 0x80])
        else:
            return out + bytes([low])


def _field(num: int, data: bytes) -> bytes:
    return _varint((num << 3) | 2) + _varint(len(data)) + data


def _aggregate(keys, datas) -> bytes:
    """The KPL aggregated-record format: magic, AggregatedRecord protobuf, MD5 of the protobuf."""
    table = list(dict.fromkeys(keys))
    pb = b"".join(_field(1, k.encode()) for k in table)
    for key, data in zip(keys, datas):
        pb += _field(3, _varint(1 << 3) + _varint(table.index(key)) + _field(3, data))
    return _MAGIC + pb + hashlib.md5(pb).digest()


def _partition(ctx) -> str:
    return ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]


def _bucket_location(ctx) -> dict:
    return {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}


def _create_delivery_stream(fh, name, stream_arn, role_arn, bucket, ctx):
    try:
        fh.create_delivery_stream(
            DeliveryStreamName=name, DeliveryStreamType="KinesisStreamAsSource",
            KinesisStreamSourceConfiguration={"KinesisStreamARN": stream_arn, "RoleARN": role_arn},
            ExtendedS3DestinationConfiguration={
                "RoleARN": role_arn, "BucketARN": f"arn:{_partition(ctx)}:s3:::{bucket}",
                "BufferingHints": {"IntervalInSeconds": 60, "SizeInMBs": 1}},
            Tags=[{"Key": "sim2real", "Value": CHECK}])
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidArgumentException":
            return False
        raise


def _delete_delivery_stream_and_wait(fh, name, timeout_s=300.0) -> None:
    """Delete the delivery stream and poll until it is gone: it keeps listing while DELETING."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fh.delete_delivery_stream(DeliveryStreamName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() >= deadline:
                raise
        time.sleep(2)
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} still exists {timeout_s:.0f}s after DeleteDeliveryStream")


def _objects(s3, bucket) -> bytes:
    keys = sorted(o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", []))
    return b"".join(s3.get_object(Bucket=bucket, Key=key)["Body"].read() for key in keys)


def _empty_and_delete(s3, bucket) -> None:
    for o in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=o["Key"])
    s3.delete_bucket(Bucket=bucket)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, done, *, timeout_s, interval_s, what):
    """``probe()`` until ``done(result)``; raises naming ``what`` and the last result on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {timeout_s}s waiting until {what}; last={last!r}")
        time.sleep(interval_s)


def _stream(ctx, shards=1) -> dict:
    """A provisioned stream of ours with ``shards`` shards, ACTIVE, its delete registered."""
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-behav-ks-")
    kin.create_stream(StreamName=name, ShardCount=shards,
                      StreamModeDetails={"StreamMode": "PROVISIONED"})
    ctx.on_cleanup(_teardown(lambda: kin.delete_stream(StreamName=name,
                                                       EnforceConsumerDeletion=True),
                             "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=name,
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    desc = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    return {"name": name, "arn": desc["StreamARN"]}


def _service_role(ctx, principal: str, statements: list) -> dict:
    """A role trusting ``principal`` with exactly ``statements`` inline."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="sim2real-inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="sim2real-inline"),
        "NoSuchEntity"))
    return {"name": name, "arn": role["Arn"]}


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
