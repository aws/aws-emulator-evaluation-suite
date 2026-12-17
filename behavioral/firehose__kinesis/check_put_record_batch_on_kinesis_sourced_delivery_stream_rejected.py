"""put-record-batch-on-kinesis-sourced-delivery-stream-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-batch-on-kinesis-sourced-delivery-stream-rejected"
GROUP = "source-type"
SERVICES = ["firehose", "kinesis"]

_TAG = "put-record-batch-on-kinesis-sourced-delivery-stream"
_DISABLED = "This operation is not permitted on KinesisStreamAsSource delivery stream type."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming its answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _delete_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            kinesis.describe_stream_summary(StreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name!r} still present 60 s after DeleteStream")


def _delete_delivery_stream(firehose, name: str) -> None:
    """Delete the delivery stream and wait until it is gone, so its role and bucket outlive it."""
    firehose.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            firehose.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} still present 240 s after its delete")


def _wait_stream_active(kinesis, name: str) -> str:
    deadline = time.monotonic() + 180
    status = None
    while time.monotonic() < deadline:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        status = summary["StreamStatus"]
        if status == "ACTIVE":
            return summary["StreamARN"]
        time.sleep(2)
    raise AssertionError(f"stream {name!r} stayed {status!r}, never ACTIVE")


def _wait_delivery_active(firehose, name: str) -> None:
    deadline = time.monotonic() + 420
    status = None
    while time.monotonic() < deadline:
        status = firehose.describe_delivery_stream(DeliveryStreamName=name)[
            "DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return
        if status == "CREATING_FAILED":
            raise AssertionError(f"delivery stream {name!r} reached CREATING_FAILED")
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} stayed {status!r}, never ACTIVE")


def _create_delivery(firehose, name: str, **config) -> None:
    """CreateDeliveryStream, retried while a just-created role is still refused as invalid."""
    delay = 2.0
    for attempt in range(10):
        try:
            firehose.create_delivery_stream(DeliveryStreamName=name, **config)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 10.0)


def _read_shard(kinesis, stream_arn: str, shard_id: str) -> list[bytes]:
    """Every record in the shard: follow the iterator until an empty batch at the tip."""
    iterator = kinesis.get_shard_iterator(StreamARN=stream_arn, ShardId=shard_id,
                                          ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    data: list[bytes] = []
    for _ in range(30):
        out = kinesis.get_records(StreamARN=stream_arn, ShardIterator=iterator)
        data.extend(r["Data"] for r in out["Records"])
        if not out["Records"] and out.get("MillisBehindLatest") == 0:
            return data
        iterator = out["NextShardIterator"]
        time.sleep(0.5)
    raise AssertionError(f"the shard read never reached the tip; {len(data)} record(s) so far")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Kinesis-sourced delivery stream refuses a 500-record PutRecordBatch for its source type
    and a 501-record one for its size, and none of it reaches the source stream, while a DirectPut
    delivery stream takes the same 500 records and Kinesis PutRecords takes 500 of its own.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/writing-with-kinesis-streams.html
    Reference: https://docs.aws.amazon.com/firehose/latest/dev/limits.html
    """
    firehose = ctx.client("firehose")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-fhk-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG}]})

    stream = ctx.unique_name("sim2real-xsvc-fhk-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": _TAG})
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kinesis, stream), "ResourceNotFoundException"))
    stream_arn = _wait_stream_active(kinesis, stream)

    role = ctx.unique_name("sim2real-xsvc-fhk-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role, "read-source-write-bucket"),
                             "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-source-write-bucket",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
                            {"Effect": "Allow",
                             "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                                        "kinesis:GetShardIterator", "kinesis:GetRecords",
                                        "kinesis:ListShards"],
                             "Resource": stream_arn},
                            {"Effect": "Allow",
                             "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket",
                                        "s3:GetBucketLocation", "s3:AbortMultipartUpload",
                                        "s3:ListBucketMultipartUploads"],
                             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
                        ]}))

    destination = {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}"}
    delivery = ctx.unique_name("sim2real-xsvc-fhk-")
    _create_delivery(firehose, delivery, DeliveryStreamType="KinesisStreamAsSource",
                     KinesisStreamSourceConfiguration={"KinesisStreamARN": stream_arn,
                                                       "RoleARN": role_arn},
                     ExtendedS3DestinationConfiguration=destination,
                     Tags=[{"Key": "sim2real", "Value": _TAG}])
    ctx.on_cleanup(_teardown(lambda: _delete_delivery_stream(firehose, delivery),
                             "ResourceNotFoundException"))
    _wait_delivery_active(firehose, delivery)

    direct = ctx.unique_name("sim2real-xsvc-fhd-")
    _create_delivery(firehose, direct, DeliveryStreamType="DirectPut",
                     ExtendedS3DestinationConfiguration=destination,
                     Tags=[{"Key": "sim2real", "Value": _TAG}])
    ctx.on_cleanup(_teardown(lambda: _delete_delivery_stream(firehose, direct),
                             "ResourceNotFoundException"))
    _wait_delivery_active(firehose, direct)

    batch = [{"Data": f"batch-{i:03d}".encode()} for i in range(500)]
    full = _refusal(lambda: firehose.put_record_batch(DeliveryStreamName=delivery, Records=batch))
    assert full == ("InvalidArgumentException", _DISABLED), (
        f"PutRecordBatch of 500 records on the Kinesis-sourced stream gave {full!r}"
    )
    over = _refusal(lambda: firehose.put_record_batch(
        DeliveryStreamName=delivery, Records=batch + [{"Data": b"batch-500"}]))
    # The record-count bound is checked before the source type.
    assert over == ("ValidationException",
                    "1 validation error detected: Value at 'records' failed to satisfy "
                    "constraint: Member must have length less than or equal to 500"), (
        f"PutRecordBatch of 501 records on the Kinesis-sourced stream gave {over!r}"
    )

    accepted = firehose.put_record_batch(DeliveryStreamName=direct, Records=batch)
    assert accepted["FailedPutCount"] == 0, (
        f"PutRecordBatch of 500 records on the DirectPut stream failed "
        f"{accepted['FailedPutCount']} of them"
    )
    ids = [r.get("RecordId") for r in accepted["RequestResponses"]]
    assert len(ids) == 500 and all(ids), (
        f"the DirectPut stream answered {len(ids)} entries, {ids.count(None)} without a RecordId"
    )

    entries = [{"Data": f"source-{i:03d}".encode(), "PartitionKey": f"pk-{i % 7}"}
               for i in range(500)]
    taken = kinesis.put_records(StreamARN=stream_arn, Records=entries)
    assert taken["FailedRecordCount"] == 0, (
        f"PutRecords of 500 records failed {taken['FailedRecordCount']} of them"
    )
    shard_id = kinesis.list_shards(StreamARN=stream_arn)["Shards"][0]["ShardId"]
    stored = _read_shard(kinesis, stream_arn, shard_id)
    assert sorted(stored) == sorted(e["Data"] for e in entries), (
        f"the source stream holds {len(stored)} records; expected exactly the 500 PutRecords "
        f"entries, first extras {[d for d in stored if not d.startswith(b'source-')][:3]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
