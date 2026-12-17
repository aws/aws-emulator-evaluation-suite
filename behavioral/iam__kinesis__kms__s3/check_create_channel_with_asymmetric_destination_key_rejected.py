"""create-channel-with-asymmetric-destination-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-with-asymmetric-destination-key-rejected"
GROUP = "negative-classes"
SERVICES = ["iam", "kinesis", "kms", "s3"]

_SETTLE_DEADLINE_S = 300.0
_GONE_DEADLINE_S = 300.0
_TAG = "kin-asym-dest"
_EXPECTED_CODE = "ValidationException"
_EXPECTED_MESSAGE = (
    "The KMS key specified in EncryptionConfiguration.KeyId must be a symmetric encryption key with "
    "KeySpec SYMMETRIC_DEFAULT and key usage ENCRYPT_DECRYPT. Asymmetric and HMAC keys are not supported."
)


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateChannel encrypting S3 delivery with an asymmetric KMS key is refused and leaves no
    channel on the stream, while the same request naming a symmetric customer managed key goes
    ACTIVE and echoes that key: only symmetric keys encrypt delivered data.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-security.html
    """
    _FAILED_TEARDOWNS.clear()
    kinesis = ctx.client("kinesis")

    symmetric_arn = _make_key(ctx, "SYMMETRIC_DEFAULT")
    asymmetric_arn = _make_key(ctx, "RSA_2048")
    stream_arn = _plain_stream(ctx)
    bucket = _bucket(ctx)
    role_arn = _role(ctx, stream_arn, bucket, [symmetric_arn, asymmetric_arn])

    good_name = ctx.unique_name(f"sim2real-{_TAG}-ok-")
    good_arn = _create_with_propagation(ctx, _request(ctx, good_name, role_arn, stream_arn, bucket, symmetric_arn))
    desc = _settle(ctx, good_arn)
    assert desc.get("EncryptionConfiguration") == {"EncryptionType": "KMS", "KeyId": symmetric_arn}, (
        f"the accepted channel should echo the symmetric key it was given; EncryptionType="
        f"{desc.get('EncryptionConfiguration', {}).get('EncryptionType')!r}, KeyId matches: "
        f"{desc.get('EncryptionConfiguration', {}).get('KeyId') == symmetric_arn!r}"
    )
    live = _channel_names(kinesis, stream_arn)
    assert good_name in live, (
        f"ListChannels filtered to the stream omitted its live ACTIVE channel: {len(live)} listed"
    )
    # A stream takes one S3-destination channel, so the accepted one goes before the refused request.
    _remove_channel(kinesis, good_arn)

    bad_name = ctx.unique_name(f"sim2real-{_TAG}-bad-")
    got = _refusal(ctx, _request(ctx, bad_name, role_arn, stream_arn, bucket, asymmetric_arn))
    assert got == (_EXPECTED_CODE, _EXPECTED_MESSAGE), (
        f"CreateChannel with an RSA_2048 destination key: expected "
        f"{(_EXPECTED_CODE, _EXPECTED_MESSAGE)!r}, got {got!r}"
    )

    names = _channel_names(kinesis, stream_arn)
    assert bad_name not in names, (
        f"the refused CreateChannel left a channel on the stream: {len(names)} listed, the refused one among them"
    )


def _left(ctx, cap_s: float, floor_s: float = 30.0) -> float:
    """A wait's cap, held under the check's remaining time with a floor."""
    remaining = ctx.time_left()
    if remaining is None:
        return cap_s
    return max(floor_s, min(cap_s, remaining - 60.0))


def _make_key(ctx, spec: str) -> str:
    kms = ctx.client("kms")
    meta = kms.create_key(
        Description=f"sim2real {_TAG} {spec}",
        KeySpec=spec,
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]

    def _schedule(key_id=meta["KeyId"]) -> None:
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

    _on_cleanup(ctx, _schedule)
    return meta["Arn"]


def _plain_stream(ctx) -> str:
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name(f"sim2real-{_TAG}-")
    kinesis.create_stream(StreamName=name, StreamModeDetails={"StreamMode": "ON_DEMAND"}, Tags={"sim2real": CHECK})

    def _drop() -> None:
        try:
            kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        until = time.monotonic() + 240.0
        while True:
            try:
                kinesis.describe_stream_summary(StreamName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > until:
                raise AssertionError(f"stream {name} still exists 240 s after DeleteStream")
            time.sleep(2)

    _on_cleanup(ctx, _drop)
    until = time.monotonic() + _left(ctx, 180.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary["StreamARN"]
        if time.monotonic() > until:
            raise AssertionError(f"stream stayed {summary['StreamStatus']!r} instead of reaching ACTIVE")
        time.sleep(2)


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name(f"sim2real-{_TAG}-b-").lower()
    params: dict = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def _drop() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=name, Delete={"Objects": keys})
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    _on_cleanup(ctx, _drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, stream_arn: str, bucket: str, key_arns: list) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-{_TAG}-r-")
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
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]

    def _drop_role() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    _on_cleanup(ctx, _drop_role)
    bucket_arn = f"arn:aws:s3:::{bucket}"
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "kinesis:DescribeStreamSummary", "kinesis:ListShards", "kinesis:GetShardIterator",
                    "kinesis:GetRecords", "kinesis:SubscribeToShard", "kinesis:RegisterStreamConsumer",
                    "kinesis:DescribeStreamConsumer", "kinesis:DeregisterStreamConsumer",
                ],
                "Resource": [stream_arn, f"{stream_arn}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:PutObject",
                           "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"],
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"],
                "Resource": key_arns,
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(doc))

    def _drop_policy() -> None:
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="deliver")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    _on_cleanup(ctx, _drop_policy)
    return arn


def _request(ctx, name: str, role_arn: str, stream_arn: str, bucket: str, key_arn: str) -> dict:
    return {
        "ChannelName": name,
        "ServiceExecutionRoleARN": role_arn,
        "StreamConfigurationList": [{"StreamARN": stream_arn, "RecordConfiguration": {"RecordFormatType": "JSON"}}],
        "S3DestinationConfiguration": {
            "StorageConfiguration": {
                "BucketARN": f"arn:aws:s3:::{bucket}",
                "ExpectedBucketOwner": ctx.account,
                "CompressionType": "GZIP",
            },
            "DataFreshnessInSeconds": 300,
        },
        "EncryptionConfiguration": {"EncryptionType": "KMS", "KeyId": key_arn},
        "Tags": {"sim2real": CHECK},
    }


def _describe(kinesis, arn: str):
    try:
        return kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_channel(kinesis, arn: str) -> None:
    try:
        kinesis.delete_channel(ChannelARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    until = time.monotonic() + _GONE_DEADLINE_S
    pause = 2.0
    while _describe(kinesis, arn) is not None:
        if time.monotonic() > until:
            raise AssertionError(f"channel still describable {_GONE_DEADLINE_S:.0f} s after DeleteChannel")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _create_with_propagation(ctx, request: dict) -> str:
    """CreateChannel, retried only while the new role cannot yet be assumed."""
    kinesis = ctx.client("kinesis")
    until = time.monotonic() + _left(ctx, 180.0)
    pause = 2.0
    for attempt in range(10):
        try:
            arn = kinesis.create_channel(**request)["ChannelDescription"]["ChannelARN"]
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "ValidationException" and "assume" in err.get("Message", "")) \
                    or attempt == 9 or time.monotonic() > until:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
            continue
        _on_cleanup(ctx, lambda a=arn: _remove_channel(kinesis, a))
        return arn
    raise AssertionError("CreateChannel never ran")


def _refusal(ctx, request: dict) -> tuple:
    """(code, message) of a CreateChannel that must be refused; a success raises."""
    kinesis = ctx.client("kinesis")
    try:
        arn = kinesis.create_channel(**request)["ChannelDescription"]["ChannelARN"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    _on_cleanup(ctx, lambda: _remove_channel(kinesis, arn))
    raise AssertionError("CreateChannel accepted an RSA_2048 key as the delivery encryption key")


def _settle(ctx, arn: str) -> dict:
    kinesis = ctx.client("kinesis")
    until = time.monotonic() + _left(ctx, _SETTLE_DEADLINE_S)
    pause = 2.0
    while True:
        desc = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
        if desc["ChannelStatus"] == "ACTIVE":
            return desc
        if desc["ChannelStatus"] == "FAILED" or time.monotonic() > until:
            raise AssertionError(f"the symmetric-key channel ended {desc['ChannelStatus']!r} instead of ACTIVE")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _channel_names(kinesis, stream_arn: str) -> set:
    names = set()
    for page in kinesis.get_paginator("list_channels").paginate(StreamFilter=[{"StreamARN": stream_arn}]):
        names.update(c["ChannelName"] for c in page["ChannelSummaries"])
    return names


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
