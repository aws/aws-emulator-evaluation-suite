"""create-channel-with-kinesis-service-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-with-kinesis-service-key-rejected"
GROUP = "channel-encryption"
SERVICES = ["kinesis"]

_SERVICE_KEY = "alias/aws/kinesis"
_EXPECTED = ("ValidationException",
             "AWS managed KMS keys are not supported. Provide a customer managed KMS key.")


def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else min(default, max(left - 60.0, 5.0))


def _gone(fn, *codes: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    try:
        pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for page in pages:
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_role(iam, role: str, policy: str) -> None:
    _gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")
    _gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")


def _drop_channel(kinesis, arn: str, budget_s: float) -> None:
    """Delete the channel and wait until DescribeChannel no longer finds it."""
    try:
        kinesis.delete_channel(ChannelARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            kinesis.describe_channel(ChannelARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"channel still present {budget_s:.0f}s after DeleteChannel")
        time.sleep(2)


def _channel_names(kinesis, stream_arn: str) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {"StreamFilter": [{"StreamARN": stream_arn}]}
    while True:
        page = kinesis.list_channels(**kwargs)
        names.update(c["ChannelName"] for c in page["ChannelSummaries"])
        if not page.get("NextToken"):
            return names
        kwargs = {"NextToken": page["NextToken"]}


def _wait_status(kinesis, arn: str, want: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
        if desc["ChannelStatus"] == want:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"channel still {desc['ChannelStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _create_with_role_retry(kinesis, **request) -> dict:
    """CreateChannel, retried while the new role's trust and grants are still propagating."""
    for attempt in range(8):
        try:
            return kinesis.create_channel(**request)["ChannelDescription"]
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            if "role" not in msg.lower() and "kms" not in msg.lower():
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CreateChannel never accepted the new role")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A channel cannot encrypt its deliveries with the Kinesis service key alias/aws/kinesis: the
    create is refused and no channel exists, while the same request with a customer key goes ACTIVE.
    """
    kinesis = ctx.client("kinesis")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    account, region = ctx.account, ctx.region

    stream = ctx.unique_name("sim2real-chkey-")
    kinesis.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                          Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _gone(lambda: kinesis.delete_stream(StreamName=stream,
                                                              EnforceConsumerDeletion=True),
                                 "ResourceNotFoundException"))

    key_arn = kms.create_key(Description=f"sim2real {CHECK}",
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    # Registered before every channel, so it runs only after each one is gone.
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7))

    partition = key_arn.split(":")[1]
    bucket = ctx.unique_name("sim2real-chkey-")
    create_bucket: dict = {"Bucket": bucket}
    if region != "us-east-1":
        create_bucket["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**create_bucket)
    ctx.on_cleanup(lambda: _empty_and_drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-chkey-")
    policy_name = "channel-delivery"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "kinesis.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": account}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy_name))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads"],
         "Resource": f"arn:{partition}:s3:::{bucket}"},
        {"Effect": "Allow",
         "Action": ["s3:PutObject", "s3:CreateMultipartUpload", "s3:UploadPart",
                    "s3:CompleteMultipartUpload", "s3:ListMultipartUploadParts"],
         "Resource": f"arn:{partition}:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"],
         "Resource": key_arn},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps(grants))

    deadline = time.monotonic() + _left(ctx, 120.0)
    while kinesis.describe_stream_summary(StreamName=stream)[
            "StreamDescriptionSummary"]["StreamStatus"] != "ACTIVE":
        assert time.monotonic() < deadline, "the source stream never became ACTIVE"
        time.sleep(2)
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)[
        "StreamDescriptionSummary"]["StreamARN"]

    def request(name: str, key_id: str) -> dict:
        return {
            "ChannelName": name,
            "ServiceExecutionRoleARN": role_arn,
            "StreamConfigurationList": [
                {"StreamARN": stream_arn, "RecordConfiguration": {"RecordFormatType": "JSON"}}
            ],
            "S3DestinationConfiguration": {"StorageConfiguration": {
                "BucketARN": f"arn:{partition}:s3:::{bucket}", "ExpectedBucketOwner": account,
                "CompressionType": "NONE",
            }},
            "EncryptionConfiguration": {"EncryptionType": "KMS", "KeyId": key_id},
            "Tags": {"sim2real": CHECK},
        }

    # The legal neighbour first: a customer key the role may use.
    control_name = ctx.unique_name("sim2real-chkey-ok-")
    control = _create_with_role_retry(kinesis, **request(control_name, key_arn))
    ctx.on_cleanup(lambda arn=control["ChannelARN"]: _drop_channel(kinesis, arn, 240.0))
    desc = _wait_status(kinesis, control["ChannelARN"], "ACTIVE", _left(ctx, 300.0))
    assert (desc["ChannelStatus"], desc["EncryptionConfiguration"]["KeyId"]) == ("ACTIVE", key_arn), (
        f"the customer-key channel ended {desc['ChannelStatus']!r}"
    )

    refused_name = ctx.unique_name("sim2real-chkey-svc-")
    try:
        made = kinesis.create_channel(**request(refused_name, _SERVICE_KEY))["ChannelDescription"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda arn=made["ChannelARN"]: _drop_channel(kinesis, arn, 240.0))
        raise AssertionError(f"CreateChannel with {_SERVICE_KEY} was accepted: {made['ChannelStatus']!r}")
    assert got == _EXPECTED, f"CreateChannel with {_SERVICE_KEY} answered {got!r}"

    names = _channel_names(kinesis, stream_arn)
    assert (refused_name in names, control_name in names) == (False, True), (
        f"after the refusal the stream lists refused={refused_name in names} "
        f"control={control_name in names}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
