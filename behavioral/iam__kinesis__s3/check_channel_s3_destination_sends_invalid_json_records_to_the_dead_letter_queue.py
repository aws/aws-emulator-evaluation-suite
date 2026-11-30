"""channel-s3-destination-sends-invalid-json-records-to-the-dead-letter-queue."""
from __future__ import annotations

import json
import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "channel-s3-destination-sends-invalid-json-records-to-the-dead-letter-queue"
GROUP = "data-plane"
SERVICES = ["iam", "kinesis", "s3"]

_DATA_FRESHNESS_S = 300
_DLQ_PREFIX = "errors/"


def _ignore_code(fn, *codes: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _wait_until(observe, is_done, *, timeout_s: float, interval_s: float, what: str):
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = observe()
        if is_done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {timeout_s}s (last observed: {last!r})")
        time.sleep(interval_s)


def _purge_and_delete_bucket(s3, name: str) -> None:
    def _undo():
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    return _undo


def _create_bucket(ctx, s3, prefix: str) -> dict:
    name = ctx.unique_name(prefix).lower().replace("_", "-")
    kwargs: dict[str, Any] = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_purge_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return {"name": name, "arn": f"arn:aws:s3:::{name}"}


def _all_objects(s3, bucket: str, prefix: str | None = None) -> list[dict]:
    kwargs: dict[str, Any] = {"Bucket": bucket}
    if prefix is not None:
        kwargs["Prefix"] = prefix
    out: list[dict] = []
    for page in s3.get_paginator("list_objects_v2").paginate(**kwargs):
        out.extend(page.get("Contents", []))
    return out


# timing:real-time — buffer: 300 s
@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A JSON-format S3 channel delivers a well-formed record to its destination bucket and
    sends a record that fails JSON validation to the configured dead-letter queue bucket instead,
    never to the primary destination.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-s3-about.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    stream_name = ctx.unique_name("sim2real-kinchdlq-str-")
    kinesis.create_stream(StreamName=stream_name, StreamModeDetails={"StreamMode": "ON_DEMAND"})
    ctx.on_cleanup(lambda: _ignore_code(
        lambda: kinesis.delete_stream(StreamName=stream_name, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    summary = _wait_until(
        lambda: kinesis.describe_stream_summary(StreamName=stream_name)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE",
        timeout_s=180.0, interval_s=3.0, what=f"stream {stream_name!r} reaching ACTIVE",
    )
    stream_arn = summary["StreamARN"]

    primary = _create_bucket(ctx, s3, "sim2real-kinchdlq-dst-")
    dlq = _create_bucket(ctx, s3, "sim2real-kinchdlq-dlq-")

    role_name = ctx.unique_name("sim2real-kinchdlq-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "kinesis.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _ignore_code(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    policy_name = "sim2real-kinchdlq-policy"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "kinesis:DescribeStreamSummary", "kinesis:DescribeStreamConsumer",
                    "kinesis:RegisterStreamConsumer", "kinesis:DeregisterStreamConsumer",
                    "kinesis:SubscribeToShard", "kinesis:GetShardIterator", "kinesis:GetRecords",
                    "kinesis:ListShards",
                ],
                "Resource": [stream_arn, f"{stream_arn}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket", "s3:AbortMultipartUpload",
                           "s3:GetBucketLocation"],
                "Resource": [primary["arn"], f"{primary['arn']}/*", dlq["arn"], f"{dlq['arn']}/*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(lambda: _ignore_code(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name), "NoSuchEntity"))

    channel_name = ctx.unique_name("sim2real-kinchdlq-chan-")

    def _create_channel():
        return kinesis.create_channel(
            ChannelName=channel_name,
            ServiceExecutionRoleARN=role_arn,
            StreamConfigurationList=[
                {"StreamARN": stream_arn, "RecordConfiguration": {"RecordFormatType": "JSON"}}
            ],
            S3DestinationConfiguration={
                "StorageConfiguration": {
                    "BucketARN": primary["arn"], "CompressionType": "NONE",
                    "ExpectedBucketOwner": ctx.account,
                },
                "DeadLetterQueueS3Configuration": {
                    "BucketARN": dlq["arn"], "ExpectedBucketOwner": ctx.account,
                    "ErrorOutputPrefix": _DLQ_PREFIX,
                },
                "DataFreshnessInSeconds": _DATA_FRESHNESS_S,
            },
        )

    # IAM eventual consistency: the just-created role is not yet assumable everywhere.
    create_deadline = time.monotonic() + 90.0
    resp = None
    while True:
        try:
            resp = _create_channel()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            retryable = code in ("AccessDeniedException", "InvalidArgumentException") or (
                code == "ValidationException" and "assume the service execution role" in str(exc)
            )
            if retryable and time.monotonic() < create_deadline:
                time.sleep(5.0)
                continue
            raise
    channel_arn = resp["ChannelDescription"]["ChannelARN"]

    def _delete_channel_fully() -> None:
        """Delete the channel and wait until it is gone, so its role and buckets outlive it."""
        _ignore_code(lambda: kinesis.delete_channel(ChannelARN=channel_arn), "ResourceNotFoundException")
        deadline = time.monotonic() + 300.0
        while True:
            try:
                status = kinesis.describe_channel(ChannelARN=channel_arn)["ChannelDescription"]["ChannelStatus"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(f"channel {channel_arn!r} still {status!r} 300s after delete")
            time.sleep(5.0)

    ctx.on_cleanup(_delete_channel_fully)

    active = _wait_until(
        lambda: kinesis.describe_channel(ChannelARN=channel_arn)["ChannelDescription"],
        lambda d: d["ChannelStatus"] in ("ACTIVE", "FAILED"),
        timeout_s=240.0, interval_s=5.0, what=f"channel {channel_arn!r} reaching ACTIVE",
    )
    assert active["ChannelStatus"] == "ACTIVE", (
        f"channel did not reach ACTIVE: {active.get('ChannelStatusReason')!r}"
    )

    token = ctx.unique_name("sim2real-kinchdlq-tok-")
    valid_entry = {"Data": json.dumps({"token": token, "kind": "valid"}).encode(),
                   "PartitionKey": ctx.unique_name("sim2real-kinchdlq-pk-valid-")}
    invalid_entry = {"Data": b"{not-valid-json" + token.encode(),
                      "PartitionKey": ctx.unique_name("sim2real-kinchdlq-pk-invalid-")}
    put_resp = kinesis.put_records(StreamName=stream_name, Records=[valid_entry, invalid_entry])
    assert put_resp["FailedRecordCount"] == 0, (
        f"PutRecords reported {put_resp['FailedRecordCount']} failed entries: {put_resp['Records']!r}"
    )
    invalid_seq = put_resp["Records"][1]["SequenceNumber"]

    def _primary_has_token() -> bool:
        for obj in _all_objects(s3, primary["name"]):
            body = s3.get_object(Bucket=primary["name"], Key=obj["Key"])["Body"].read().decode("utf-8")
            if token in body:
                return True
        return False

    def _dlq_entry_for(seq: str) -> dict | None:
        for obj in _all_objects(s3, dlq["name"], prefix=_DLQ_PREFIX):
            body = s3.get_object(Bucket=dlq["name"], Key=obj["Key"])["Body"].read()
            entry = json.loads(body)
            if entry.get("sequenceNumber") == seq:
                return entry
        return None

    try:
        state = _wait_until(
            lambda: (_primary_has_token(), _dlq_entry_for(invalid_seq)),
            lambda s: s[0] and s[1] is not None,
            timeout_s=_DATA_FRESHNESS_S + 900.0, interval_s=5.0,
            what="the valid record reaching the primary bucket and the invalid record's error reaching the dead-letter queue",
        )
    except AssertionError:
        def _dump(bucket):
            out = []
            for obj in _all_objects(s3, bucket):
                body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
                out.append((obj["Key"], body[:300]))
            return out
        raise AssertionError(f"delivery incomplete; primary={_dump(primary['name'])!r}; dlq={_dump(dlq['name'])!r}")
    dlq_entry = state[1]

    # The primary bucket holds exactly one object, and its only record is the valid one.
    primary_objects = _all_objects(s3, primary["name"])
    assert len(primary_objects) == 1, (
        f"expected exactly one object in the primary bucket, got {[o['Key'] for o in primary_objects]!r}"
    )
    key = primary_objects[0]["Key"]
    body = s3.get_object(Bucket=primary["name"], Key=key)["Body"].read().decode("utf-8")
    records = [json.loads(line) for line in body.splitlines() if line.strip()]
    assert records == [json.loads(valid_entry["Data"])], (
        f"primary object {key!r} must hold only the valid record {valid_entry['Data']!r}; got {body!r}"
    )

    assert dlq_entry["errorCode"] == "Record.InvalidJson", (
        f"expected the dead-letter entry's errorCode to be 'Record.InvalidJson', got {dlq_entry!r}"
    )
    assert dlq_entry["streamArn"] == stream_arn, (
        f"expected the dead-letter entry to name this check's own stream {stream_arn!r}, got {dlq_entry!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
