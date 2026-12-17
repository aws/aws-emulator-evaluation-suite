"""s3-channel-delivers-records-read-from-a-customer-key-encrypted-stream."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-channel-delivers-records-read-from-a-customer-key-encrypted-stream"
GROUP = "data-plane"
SERVICES = ["iam", "kinesis", "kms", "s3"]

_FRESHNESS_S = 300
_DELIVERY_DEADLINE_S = 900.0
_SETTLE_DEADLINE_S = 300.0
_RECORD_COUNT = 6
_LABEL = "kin-cmk-src"


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


# timing:real-time — buffer: 300 s https://docs.aws.amazon.com/streams/latest/dev/data-delivery-s3-about.html
@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A channel whose source stream is encrypted with a customer managed key, and whose role may
    decrypt with that key, delivers every record's plaintext JSON to the S3 bucket, stored under
    SSE-S3 when the channel names no destination key.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-iam.html
    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-security.html
    """
    _FAILED_TEARDOWNS.clear()
    kinesis = ctx.client("kinesis")
    s3 = ctx.client("s3")

    key_arn = _own_key(ctx)
    stream_name, stream_arn = _encrypted_stream(ctx, key_arn)

    summary = kinesis.describe_stream_summary(StreamName=stream_name)["StreamDescriptionSummary"]
    assert (summary["EncryptionType"], summary.get("KeyId")) == ("KMS", key_arn), (
        f"the source stream should report KMS encryption under the created key; got "
        f"EncryptionType={summary['EncryptionType']!r} and a KeyId equal to it: "
        f"{summary.get('KeyId') == key_arn!r}"
    )

    bucket = _landing_bucket(ctx)
    role_arn = _delivery_role(ctx, stream_arn, bucket, key_arn)

    channel_arn = _open_channel(ctx, role_arn, stream_arn, bucket)
    _await_active(ctx, channel_arn)

    marker = ctx.unique_name("m-")
    batch = [
        {
            "Data": json.dumps({"marker": marker, "n": i, "note": f"row {i} of {_RECORD_COUNT}"}).encode(),
            "PartitionKey": f"pk-{i % 3}",
        }
        for i in range(_RECORD_COUNT)
    ]
    put = kinesis.put_records(StreamName=stream_name, Records=batch)
    assert put["FailedRecordCount"] == 0, (
        f"PutRecords on the encrypted stream failed {put['FailedRecordCount']} entries: "
        f"{[r.get('ErrorCode') for r in put['Records']]!r}"
    )
    assert put.get("EncryptionType") == "KMS", (
        f"PutRecords on the encrypted stream should report EncryptionType KMS, got "
        f"{put.get('EncryptionType')!r}"
    )

    found = _collect_delivered(ctx, s3, bucket, marker)
    numbers = sorted({row["n"] for row, _ in found})
    assert numbers == list(range(_RECORD_COUNT)), (
        f"expected the plaintext of records 0..{_RECORD_COUNT - 1} in the bucket, found {numbers!r}"
    )
    for row, _ in found:
        want = f"row {row['n']} of {_RECORD_COUNT}"
        assert row.get("note") == want, f"record {row['n']} arrived as {row!r}, expected note {want!r}"

    for key in sorted({k for _, k in found}):
        head = s3.head_object(Bucket=bucket, Key=key)
        assert head.get("ServerSideEncryption") == "AES256", (
            f"delivered object {key!r} should be stored under SSE-S3 (AES256), got "
            f"{head.get('ServerSideEncryption')!r}"
        )


def _left(ctx, cap_s: float, floor_s: float = 30.0) -> float:
    """Seconds a wait may take: its cap, held under the check's remaining time with a floor."""
    remaining = ctx.time_left()
    if remaining is None:
        return cap_s
    return max(floor_s, min(cap_s, remaining - 60.0))


def _own_key(ctx) -> str:
    kms = ctx.client("kms")
    key = kms.create_key(
        Description=f"sim2real {_LABEL} stream key",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = key["KeyId"]

    def _retire() -> None:
        try:
            _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "KMSInvalidStateException":
                try:
                    _key_state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
                except Exception:
                    raise exc
                if _key_state not in ("PendingDeletion", "PendingReplicaDeletion"):
                    raise
            if exc.response["Error"]["Code"] not in ("NotFoundException", "KMSInvalidStateException"):
                raise

    _on_cleanup(ctx, _retire)
    return key["Arn"]


def _stream_gone(kinesis, name: str) -> bool:
    try:
        kinesis.describe_stream_summary(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _encrypted_stream(ctx, key_arn: str) -> tuple[str, str]:
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name(f"sim2real-{_LABEL}-")
    kinesis.create_stream(
        StreamName=name, StreamModeDetails={"StreamMode": "ON_DEMAND"}, Tags={"sim2real": CHECK}
    )

    def _drop() -> None:
        try:
            kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        until = time.monotonic() + 240.0
        while not _stream_gone(kinesis, name):
            if time.monotonic() > until:
                raise AssertionError(f"stream {name} still exists 240 s after DeleteStream")
            time.sleep(2)

    _on_cleanup(ctx, _drop)
    _await_stream(ctx, name)
    kinesis.start_stream_encryption(StreamName=name, EncryptionType="KMS", KeyId=key_arn)
    summary = _await_stream(ctx, name)
    return name, summary["StreamARN"]


def _await_stream(ctx, name: str) -> dict:
    kinesis = ctx.client("kinesis")
    until = time.monotonic() + _left(ctx, 180.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        if time.monotonic() > until:
            raise AssertionError(f"stream stayed {summary['StreamStatus']!r} instead of reaching ACTIVE")
        time.sleep(2)


def _landing_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name(f"sim2real-{_LABEL}-out-").lower()
    params: dict = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def _empty_and_drop() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=name, Delete={"Objects": keys})
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    _on_cleanup(ctx, _empty_and_drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _delivery_role(ctx, stream_arn: str, bucket: str, key_arn: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-{_LABEL}-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "kinesis.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:aws:kinesis:{ctx.region}:{ctx.account}:channel/*"},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    _on_cleanup(ctx, _drop_role)
    bucket_arn = f"arn:aws:s3:::{bucket}"
    permissions = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ReadSource",
                "Effect": "Allow",
                "Action": [
                    "kinesis:DescribeStreamSummary", "kinesis:ListShards", "kinesis:GetShardIterator",
                    "kinesis:GetRecords", "kinesis:SubscribeToShard", "kinesis:RegisterStreamConsumer",
                    "kinesis:DescribeStreamConsumer", "kinesis:DeregisterStreamConsumer",
                ],
                "Resource": [stream_arn, f"{stream_arn}/*"],
            },
            {
                "Sid": "WriteObjects",
                "Effect": "Allow",
                "Action": [
                    "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:PutObject",
                    "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
                ],
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
            },
            {
                "Sid": "KMSForCreateTimeValidation",
                "Effect": "Allow",
                "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
                "Resource": [key_arn],
                "Condition": {"StringEqualsIfExists": {"kms:ViaService": f"kinesis.{ctx.region}.amazonaws.com"}},
            },
            {
                "Sid": "KMSForDecryptSourceStreamRecords",
                "Effect": "Allow",
                "Action": "kms:Decrypt",
                "Resource": [key_arn],
                "Condition": {
                    "StringEqualsIfExists": {"kms:ViaService": f"kinesis.{ctx.region}.amazonaws.com"},
                    "StringEquals": {"kms:EncryptionContext:aws:kinesis:arn": stream_arn},
                },
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="delivery", PolicyDocument=json.dumps(permissions))

    def _drop_policy() -> None:
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="delivery")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    _on_cleanup(ctx, _drop_policy)
    return arn


def _channel_status(kinesis, arn: str):
    try:
        return kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _open_channel(ctx, role_arn: str, stream_arn: str, bucket: str) -> str:
    """CreateChannel, retried only while the new role cannot yet be assumed."""
    kinesis = ctx.client("kinesis")
    until = time.monotonic() + _left(ctx, 180.0)
    wait_s = 2.0
    for attempt in range(10):
        try:
            resp = kinesis.create_channel(
                ChannelName=ctx.unique_name(f"sim2real-{_LABEL}-ch-"),
                ServiceExecutionRoleARN=role_arn,
                StreamConfigurationList=[
                    {"StreamARN": stream_arn, "RecordConfiguration": {"RecordFormatType": "JSON"}}
                ],
                S3DestinationConfiguration={
                    "StorageConfiguration": {
                        "BucketARN": f"arn:aws:s3:::{bucket}",
                        "ExpectedBucketOwner": ctx.account,
                        "CompressionType": "NONE",
                    },
                    "DataFreshnessInSeconds": _FRESHNESS_S,
                },
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            not_assumable = err["Code"] == "ValidationException" and "assume" in err.get("Message", "")
            if not not_assumable or attempt == 9 or time.monotonic() > until:
                raise
            time.sleep(wait_s)
            wait_s = min(wait_s * 2, 20.0)
    arn = resp["ChannelDescription"]["ChannelARN"]

    def _close() -> None:
        try:
            kinesis.delete_channel(ChannelARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        until_gone = time.monotonic() + 300.0
        while _channel_status(kinesis, arn) is not None:
            if time.monotonic() > until_gone:
                raise AssertionError("channel still describable 300 s after DeleteChannel")
            time.sleep(2)

    _on_cleanup(ctx, _close)
    return arn


def _await_active(ctx, arn: str) -> None:
    kinesis = ctx.client("kinesis")
    until = time.monotonic() + _left(ctx, _SETTLE_DEADLINE_S)
    pause = 2.0
    while True:
        desc = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
        if desc["ChannelStatus"] == "ACTIVE":
            return
        if desc["ChannelStatus"] == "FAILED" or time.monotonic() > until:
            raise AssertionError(
                f"channel ended {desc['ChannelStatus']!r} instead of ACTIVE "
                f"(reason present: {bool(desc.get('ChannelStatusReason'))!r})"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _rows(text: str) -> list:
    """Every JSON value in ``text``, whether newline-delimited or concatenated."""
    decoder = json.JSONDecoder()
    out, pos = [], 0
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            return out
        value, pos = decoder.raw_decode(text, pos)
        out.append(value)


def _collect_delivered(ctx, s3, bucket: str, marker: str) -> list:
    """(row, object key) for every delivered row carrying ``marker``, once all are present."""
    until = time.monotonic() + _left(ctx, _DELIVERY_DEADLINE_S)
    pause = 2.0
    while True:
        found = []
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode("utf-8")
                found.extend(
                    (row, obj["Key"]) for row in _rows(body)
                    if isinstance(row, dict) and row.get("marker") == marker
                )
        if len({row["n"] for row, _ in found}) >= _RECORD_COUNT or time.monotonic() > until:
            return found
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
