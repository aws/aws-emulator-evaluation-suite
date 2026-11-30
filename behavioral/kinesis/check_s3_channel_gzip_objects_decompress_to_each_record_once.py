"""s3-channel-gzip-objects-decompress-to-each-record-once."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-channel-gzip-objects-decompress-to-each-record-once"
GROUP = "data-plane"
SERVICES = ["kinesis"]

_DELIVERY_BUDGET_S = 900.0
_RECORDS = 6
_QUIET_READS = 12
_QUIET_PAUSE_S = 30.0


def _swallow_missing(code: str, undo):
    def teardown() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return teardown


def _wipe_bucket(s3, bucket: str) -> None:
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    if listed:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]})
    s3.delete_bucket(Bucket=bucket)


def _channel_status(kinesis, arn: str) -> str | None:
    try:
        return kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]["ChannelStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _retire_channel(kinesis, arn: str) -> None:
    """Delete the channel after any CREATING/UPDATING phase and wait until it stops describing."""
    pause = 1.0
    for _ in range(12):
        if _channel_status(kinesis, arn) not in ("CREATING", "UPDATING"):
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    if _channel_status(kinesis, arn) not in (None, "DELETING"):
        _swallow_missing("ResourceNotFoundException", lambda: kinesis.delete_channel(ChannelARN=arn))()
    stop = time.monotonic() + 240
    pause = 1.0
    while _channel_status(kinesis, arn) is not None:
        if time.monotonic() > stop:
            raise AssertionError(f"channel {arn} still describes 240s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _json_values(text: str) -> list:
    """Each JSON document in ``text``, whatever whitespace separates them."""
    decoder = json.JSONDecoder()
    values, pos = [], 0
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            return values
        value, pos = decoder.raw_decode(text, pos)
        values.append(value)


# timing:real-time — buffer: 300 s https://docs.aws.amazon.com/kinesis/latest/APIReference/API_S3DestinationConfiguration.html
@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """With GZIP compression an S3 delivery writes gzip objects whose decompressed JSON holds
    every record put after the channel went ACTIVE exactly once, and nothing else.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-quotas.html
    """
    kinesis = ctx.client("kinesis")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tagset = {"sim2real": CHECK}

    stream = ctx.unique_name("sim2real-gzdeliv-src-")
    kinesis.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"}, Tags=tagset)
    ctx.on_cleanup(
        _swallow_missing(
            "ResourceNotFoundException",
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        )
    )
    kinesis.get_waiter("stream_exists").wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    bucket = ctx.unique_name("sim2real-gzdeliv-dst-").lower()
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _wipe_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    role = ctx.unique_name("sim2real-gzdeliv-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "kinesis.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing("NoSuchEntity", lambda: iam.delete_role(RoleName=role)))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "kinesis:DescribeStreamSummary",
                    "kinesis:ListShards",
                    "kinesis:GetShardIterator",
                    "kinesis:GetRecords",
                    "kinesis:RegisterStreamConsumer",
                    "kinesis:DescribeStreamConsumer",
                    "kinesis:DeregisterStreamConsumer",
                    "kinesis:SubscribeToShard",
                ],
                "Resource": [stream_arn, f"{stream_arn}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation",
                           "s3:AbortMultipartUpload"],
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="gz-delivery", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _swallow_missing("NoSuchEntity", lambda: iam.delete_role_policy(RoleName=role, PolicyName="gz-delivery"))
    )

    channel = ctx.unique_name("sim2real-gzdeliv-ch-")
    made = None
    for attempt in range(8):
        # A just-created role is not assumable by the service until IAM propagates it.
        try:
            made = kinesis.create_channel(
                ChannelName=channel,
                ServiceExecutionRoleARN=role_arn,
                StreamConfigurationList=[{"StreamARN": stream_arn, "RecordConfiguration": {"RecordFormatType": "JSON"}}],
                S3DestinationConfiguration={
                    "DataFreshnessInSeconds": 300,
                    "StorageConfiguration": {
                        "BucketARN": bucket_arn,
                        "ExpectedBucketOwner": ctx.account,
                        "CompressionType": "GZIP",
                    },
                },
                Tags=tagset,
            )
            break
        except ClientError as exc:
            if not exc.response["Error"].get("Message", "").startswith("Unable to assume") or attempt == 7:
                raise
            time.sleep(min(5 * 2**attempt, 30))
    channel_arn = made["ChannelDescription"]["ChannelARN"]
    ctx.on_cleanup(lambda: _retire_channel(kinesis, channel_arn))

    stop = time.monotonic() + 300
    pause = 1.0
    while True:
        desc = kinesis.describe_channel(ChannelARN=channel_arn)["ChannelDescription"]
        if desc["ChannelStatus"] not in ("CREATING", "UPDATING") or time.monotonic() > stop:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert desc["ChannelStatus"] == "ACTIVE", (
        f"channel is {desc['ChannelStatus']!r}: {desc.get('ChannelStatusReason')!r}"
    )
    compression = desc["S3DestinationConfiguration"]["StorageConfiguration"]["CompressionType"]
    assert compression == "GZIP", f"DescribeChannel reports CompressionType {compression!r}"

    run_id = ctx.unique_name("gz-")
    sent = kinesis.put_records(
        StreamName=stream,
        Records=[
            {"Data": json.dumps({"run": run_id, "n": i, "note": "x" * (40 + i)}).encode(), "PartitionKey": f"pk-{i}"}
            for i in range(_RECORDS)
        ],
    )
    assert sent["FailedRecordCount"] == 0, f"PutRecords failed {sent['FailedRecordCount']} record(s)"

    decoded: dict[str, list] = {}

    def read_new_objects() -> list:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            key = obj["Key"]
            if key in decoded:
                continue
            raw = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            assert raw[:2] == b"\x1f\x8b", f"object {key!r} does not start with the gzip magic: {raw[:8]!r}"
            decoded[key] = _json_values(gzip.decompress(raw).decode("utf-8"))
        return [r for values in decoded.values() for r in values]

    budget = min(_DELIVERY_BUDGET_S, (ctx.time_left() or _DELIVERY_BUDGET_S) - 60)
    stop = time.monotonic() + budget
    pause = 1.0
    while True:
        delivered = read_new_objects()
        if len(delivered) >= _RECORDS or time.monotonic() > stop:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)

    if len(delivered) >= _RECORDS:
        # A redelivery or a late stranger lands in a later object: keep reading for longer than
        # one DataFreshnessInSeconds interval so the assertions see every object delivered.
        for _ in range(_QUIET_READS):
            time.sleep(_QUIET_PAUSE_S)
            delivered = read_new_objects()

    ours = sorted(r["n"] for r in delivered if isinstance(r, dict) and r.get("run") == run_id)
    assert ours == list(range(_RECORDS)), (
        f"after {len(decoded)} object(s), the decompressed records carry n={ours!r}, "
        f"expected each of 0..{_RECORDS - 1} once"
    )
    strangers = [r for r in delivered if not (isinstance(r, dict) and r.get("run") == run_id)]
    assert strangers == [], f"the objects hold {len(strangers)} record(s) that were never put"
    by_n = {r["n"]: r for r in delivered}
    assert all(by_n[i]["note"] == "x" * (40 + i) for i in range(_RECORDS)), "a record's payload changed in transit"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
