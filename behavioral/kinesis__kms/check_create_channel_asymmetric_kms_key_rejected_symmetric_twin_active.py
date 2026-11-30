"""create-channel-asymmetric-kms-key-rejected-symmetric-twin-active."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-asymmetric-kms-key-rejected-symmetric-twin-active"
GROUP = "negative-classes"
SERVICES = ["kinesis", "kms"]

# What CreateChannel answers while a new role or its inline policy is still propagating.
_PROPAGATION_MESSAGES = {
    "Unable to assume the service execution role. Verify that the role exists and the trust "
    "policy allows Kinesis service principal and sts:AssumeRole permissions.",
    "Unable to access the S3 bucket specified in S3DestinationConfiguration.StorageConfiguration."
    "BucketARN. Verify that the service execution role has sufficient permissions and the "
    "expected bucket owner matches the actual bucket owner.",
}

_SYMMETRIC_ONLY = (
    "The KMS key specified in EncryptionConfiguration.KeyId must be a symmetric encryption key "
    "with KeySpec SYMMETRIC_DEFAULT and key usage ENCRYPT_DECRYPT. Asymmetric and HMAC keys are "
    "not supported."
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


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected CreateChannel to be refused, but it returned {result!r}")


def _wait(ctx, read, done, what: str, floor_s: float = 20.0, cap_s: float = 240.0):
    """Poll ``read()`` until ``done(value)``; the bound follows the time the check has left."""
    budget = max(floor_s, min(cap_s, (ctx.time_left() or cap_s) - 60.0))
    deadline = time.monotonic() + budget
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {last!r}")
        time.sleep(2)


def _stream(ctx, kinesis, label: str) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    kinesis.create_stream(StreamName=name, StreamModeDetails={"StreamMode": "ON_DEMAND"})
    _on_cleanup(ctx, 
        _teardown(
            lambda n=name: kinesis.delete_stream(StreamName=n, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    summary = _wait(
        ctx,
        lambda: kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE",
        f"stream {label} ACTIVE",
    )
    return summary["StreamARN"]


def _channel_gone(kinesis, arn: str) -> bool:
    try:
        kinesis.describe_channel(ChannelARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_channel(ctx, kinesis, arn: str) -> None:
    """Delete the channel and wait until it is gone, so its role and keys outlive it."""
    try:
        kinesis.delete_channel(ChannelARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait(ctx, lambda: _channel_gone(kinesis, arn), bool, "channel deleted", floor_s=60.0, cap_s=300.0)


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _channels_on(kinesis, stream_arn: str) -> list[str]:
    names, token = [], None
    while True:
        kwargs = {"StreamFilter": [{"StreamARN": stream_arn}]}
        if token:
            kwargs["NextToken"] = token
        page = kinesis.list_channels(**kwargs)
        names += [c["ChannelName"] for c in page.get("ChannelSummaries", [])]
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """S3 data delivery encrypts only under a symmetric KMS key: CreateChannel naming an RSA
    ENCRYPT_DECRYPT key is refused and leaves its stream with no channel, while the same request
    naming a symmetric key the role may equally use reaches ACTIVE and reports that key.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-security.html
    """
    _FAILED_TEARDOWNS.clear()
    kinesis = ctx.client("kinesis")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    account = ctx.client("sts").get_caller_identity()["Account"]
    tag = [{"TagKey": "sim2real", "TagValue": CHECK}]

    symmetric = kms.create_key(
        Description="sim2real-xsvc delivery key, symmetric", KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT", Tags=tag,
    )["KeyMetadata"]
    _on_cleanup(ctx, lambda k=symmetric["KeyId"]: _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7))
    asymmetric = kms.create_key(
        Description="sim2real-xsvc delivery key, RSA", KeySpec="RSA_2048",
        KeyUsage="ENCRYPT_DECRYPT", Tags=tag,
    )["KeyMetadata"]
    _on_cleanup(ctx, lambda k=asymmetric["KeyId"]: _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7))
    assert asymmetric["KeySpec"] == "RSA_2048" and symmetric["KeySpec"] == "SYMMETRIC_DEFAULT", (
        f"key specs are {asymmetric['KeySpec']!r} and {symmetric['KeySpec']!r}"
    )

    bucket = ctx.unique_name("sim2real-xsvc-dlv-").lower()
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    _on_cleanup(ctx, _teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    role = ctx.unique_name("sim2real-xsvc-dlvrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "kinesis.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    _on_cleanup(ctx, _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    # Both keys carry the same grant, so the refusal can only come from the key's type.
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket",
                                           "s3:AbortMultipartUpload", "s3:GetBucketLocation"],
             "Resource": [bucket_arn, f"{bucket_arn}/*"]},
            {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"],
             "Resource": [symmetric["Arn"], asymmetric["Arn"]]},
            {"Effect": "Allow", "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                                           "kinesis:GetRecords", "kinesis:GetShardIterator",
                                           "kinesis:ListShards", "kinesis:SubscribeToShard"],
             "Resource": f"arn:aws:kinesis:{ctx.region}:{account}:stream/sim2real-xsvc-*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="delivery", PolicyDocument=json.dumps(grants))
    _on_cleanup(ctx, _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="delivery"), "NoSuchEntity"))

    twin_stream = _stream(ctx, kinesis, "dlvsym")
    refused_stream = _stream(ctx, kinesis, "dlvrsa")

    def create(name: str, stream_arn: str, key_arn: str):
        return kinesis.create_channel(
            ChannelName=name,
            ServiceExecutionRoleARN=role_arn,
            StreamConfigurationList=[{"StreamARN": stream_arn, "RecordConfiguration": {"RecordFormatType": "JSON"}}],
            S3DestinationConfiguration={"StorageConfiguration": {
                "BucketARN": bucket_arn, "ExpectedBucketOwner": account, "CompressionType": "NONE"}},
            EncryptionConfiguration={"EncryptionType": "KMS", "KeyId": key_arn},
            Tags={"sim2real": CHECK},
        )["ChannelDescription"]

    # The symmetric twin goes first: once it is accepted, the role is usable, so the refusal below
    # cannot be the role still propagating.
    twin_name = ctx.unique_name("sim2real-xsvc-dlvsym-")
    twin = None
    for attempt in range(10):
        try:
            twin = create(twin_name, twin_stream, symmetric["Arn"])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or err.get("Message") not in _PROPAGATION_MESSAGES:
                raise
            if attempt == 9 or (ctx.time_left() or 600.0) < 120.0:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert twin is not None, "CreateChannel with the symmetric key never returned a channel"
    _on_cleanup(ctx, lambda a=twin["ChannelARN"]: _delete_channel(ctx, kinesis, a))

    refused_name = ctx.unique_name("sim2real-xsvc-dlvrsa-")
    leaked = []

    def attempt_refused():
        desc = create(refused_name, refused_stream, asymmetric["Arn"])
        leaked.append(desc["ChannelARN"])
        _on_cleanup(ctx, lambda a=desc["ChannelARN"]: _delete_channel(ctx, kinesis, a))
        return desc

    got = _refusal(attempt_refused)
    assert got == ("ValidationException", _SYMMETRIC_ONLY), f"CreateChannel with an RSA_2048 key answered {got!r}"
    assert leaked == [], f"the refused request still created {len(leaked)} channel(s)"
    on_refused = _channels_on(kinesis, refused_stream)
    assert on_refused == [], f"the stream named in the refused request lists channels {on_refused!r}"

    active = _wait(
        ctx,
        lambda: kinesis.describe_channel(ChannelARN=twin["ChannelARN"])["ChannelDescription"],
        lambda d: d["ChannelStatus"] == "ACTIVE",
        "symmetric channel ACTIVE",
        floor_s=60.0,
        cap_s=600.0,
    )
    assert active["ChannelStatus"] == "ACTIVE", f"the symmetric-key channel ended {active['ChannelStatus']!r}"
    enc = active.get("EncryptionConfiguration") or {}
    assert enc.get("EncryptionType") == "KMS", f"the channel reports EncryptionType {enc.get('EncryptionType')!r}"
    assert enc.get("KeyId") == symmetric["Arn"], (
        f"the channel reports a KeyId of shape {str(enc.get('KeyId'))[:12]!r}..., not the symmetric key's ARN"
    )
    on_twin = _channels_on(kinesis, twin_stream)
    assert on_twin == [twin_name], f"the symmetric stream lists {len(on_twin)} channel(s), expected only its own"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
