"""channel-s3-freshness-beyond-900-seconds-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "channel-s3-freshness-beyond-900-seconds-rejected"
GROUP = "validation"
SERVICES = ["kafka"]

_RANGE_MESSAGE = "Data freshness must be between 300 and 900 seconds."


def _left(ctx, cap_s: float) -> float:
    """cap_s, or less when the runner has less time left for this check."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 120.0))


def _poll(read, done, budget_s: float, what: str):
    """Read until done(value); back off from 2 s to 20 s and raise when budget_s is spent."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _cluster_state(msk, arn: str) -> str:
    try:
        return msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "ABSENT"
        raise


def _remove_cluster(msk, arn: str) -> None:
    """Delete once the cluster leaves CREATING or UPDATING, then wait until it is gone."""
    state = _poll(lambda: _cluster_state(msk, arn), lambda s: s not in ("CREATING", "UPDATING"),
                  1800.0, "cluster settling before delete")
    if state != "ABSENT" and state != "DELETING":
        try:
            msk.delete_cluster(ClusterArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    _poll(lambda: _cluster_state(msk, arn), lambda s: s == "ABSENT", 1800.0, "cluster deletion")


def _remove_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"objects left in {bucket}: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _remove_topic(msk, cluster_arn: str, topic: str) -> None:
    try:
        msk.delete_topic(ClusterArn=cluster_arn, TopicName=topic)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NotFoundException", "UnknownTopicOrPartitionException"):
            raise


def _channel_status(msk, cluster_arn: str, channel_arn: str) -> str:
    try:
        return msk.describe_channel(ClusterArn=cluster_arn, ChannelArn=channel_arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "ABSENT"
        raise


def _remove_channel(msk, cluster_arn: str, channel_arn: str) -> None:
    """A channel is deletable once it leaves CREATING; wait until DescribeChannel finds none."""
    status = _poll(lambda: _channel_status(msk, cluster_arn, channel_arn),
                   lambda s: s in ("ACTIVE", "FAILED", "SUSPENDED", "DELETING", "ABSENT"),
                   900.0, "channel settling before delete")
    if status not in ("DELETING", "ABSENT"):
        try:
            msk.delete_channel(ClusterArn=cluster_arn, ChannelArn=channel_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    _poll(lambda: _channel_status(msk, cluster_arn, channel_arn), lambda s: s == "ABSENT",
          900.0, "channel deletion")


def _channel_names(msk, cluster_arn: str) -> set:
    names, token = set(), None
    while True:
        kwargs = {"ClusterArn": cluster_arn}
        if token:
            kwargs["NextToken"] = token
        page = msk.list_channels(**kwargs)
        names |= {c["ChannelName"] for c in page.get("Channels", [])}
        token = page.get("NextToken")
        if not token:
            return names


def _settled_create(create):
    """CreateChannel, retried while a new topic or role is not yet visible to the channel service."""
    deadline = time.monotonic() + 300.0
    pause = 2.0
    attempts = 0
    while True:
        attempts += 1
        try:
            return create()
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "").lower()
            warming = exc.response["Error"]["Code"] == "BadRequestException" and (
                "does not exist" in text or "assume" in text
            )
            if not warming or attempts >= 10 or time.monotonic() >= deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _refusal(msk, cluster_arn: str, create):
    """(code, message) of a refused CreateChannel; an accepted one is deleted and fails the check."""
    try:
        made = _settled_create(create)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    _remove_channel(msk, cluster_arn, made["ChannelArn"])
    raise AssertionError(f"CreateChannel was accepted where a refusal was expected: {made!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An S3 channel accepts a data freshness of exactly 900 seconds and becomes ACTIVE with it,
    while 901 and 299, one past each end of the documented 300-900 range, are refused.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/limits.html
    """
    msk = ctx.client("kafka")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    cluster_name = ctx.unique_name("sim2real-fresh-")
    cluster_arn = msk.create_cluster_v2(
        ClusterName=cluster_name,
        Provisioned={
            "KafkaVersion": "3.8.x",
            "NumberOfBrokerNodes": 3,
            "BrokerNodeGroupInfo": {
                "InstanceType": "express.m7g.large",
                "ClientSubnets": ctx.network().subnet_ids[:3],
            },
        },
        Tags={"sim2real": CHECK},
    )["ClusterArn"]
    ctx.on_cleanup(lambda arn=cluster_arn: _remove_cluster(msk, arn))

    bucket = ctx.unique_name("sim2real-fresh-sink-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-fresh-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "kafka.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: iam.delete_role(RoleName=r))
    write = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket", "s3:AbortMultipartUpload"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="deliver", PolicyDocument=json.dumps(write))
    ctx.on_cleanup(lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="deliver"))

    state = _poll(lambda: _cluster_state(msk, cluster_arn), lambda s: s in ("ACTIVE", "FAILED"),
                  _left(ctx, 2700.0), "cluster becoming ACTIVE")
    assert state == "ACTIVE", f"the Express cluster settled in {state!r}, expected ACTIVE"

    topic = ctx.unique_name("sim2real-fresh-topic-")
    msk.create_topic(ClusterArn=cluster_arn, TopicName=topic, PartitionCount=1, ReplicationFactor=3)
    ctx.on_cleanup(lambda t=topic: _remove_topic(msk, cluster_arn, t))
    # The topic APIs reflect broker state that refreshes about once a minute.
    topic_arn = _poll(lambda: msk.describe_topic(ClusterArn=cluster_arn, TopicName=topic),
                      lambda d: d.get("Status") == "ACTIVE", _left(ctx, 300.0),
                      "topic becoming ACTIVE")["TopicArn"]

    def request(name: str, freshness: int):
        return lambda: msk.create_channel(
            ClusterArn=cluster_arn,
            ChannelName=name,
            TopicConfigurationList=[{"TopicArn": topic_arn, "RecordConverter": {"ValueConverter": "STRING"}}],
            S3DestinationConfiguration={
                "ServiceExecutionRoleArn": role_arn,
                "DataFreshnessInSeconds": freshness,
                "Storage": {"BucketArn": f"arn:aws:s3:::{bucket}", "StorageClass": "STANDARD",
                            "CompressionType": "GZIP", "OutputPrefix": "records/"},
                "DeadLetterQueueS3": {"BucketArn": f"arn:aws:s3:::{bucket}", "ErrorOutputPrefix": "undelivered/"},
            },
            Tags={"sim2real": CHECK},
        )

    over = ctx.unique_name("sim2real-fresh-901-")
    got = _refusal(msk, cluster_arn, request(over, 901))
    assert got == ("BadRequestException", _RANGE_MESSAGE), f"freshness 901 answered {got!r}"

    under = ctx.unique_name("sim2real-fresh-299-")
    got = _refusal(msk, cluster_arn, request(under, 299))
    assert got == ("BadRequestException", _RANGE_MESSAGE), f"freshness 299 answered {got!r}"

    at_limit = ctx.unique_name("sim2real-fresh-900-")
    channel_arn = _settled_create(request(at_limit, 900))["ChannelArn"]
    ctx.on_cleanup(lambda arn=channel_arn: _remove_channel(msk, cluster_arn, arn))
    assert channel_arn.startswith(f"arn:aws:kafka:{ctx.region}:{ctx.account}:"), (
        f"CreateChannel returned an ARN of unexpected form: {channel_arn!r}"
    )

    status = _poll(lambda: _channel_status(msk, cluster_arn, channel_arn),
                   lambda s: s in ("ACTIVE", "FAILED", "SUSPENDED"), _left(ctx, 900.0),
                   "channel at 900 s freshness settling")
    assert status == "ACTIVE", f"the channel with freshness 900 settled in {status!r}, expected ACTIVE"
    described = msk.describe_channel(ClusterArn=cluster_arn, ChannelArn=channel_arn)
    kept = described["S3DestinationConfiguration"]["DataFreshnessInSeconds"]
    assert kept == 900, f"DescribeChannel reports freshness {kept!r}, expected the 900 it was created with"

    names = _channel_names(msk, cluster_arn)
    assert at_limit in names, f"ListChannels omits the accepted channel; it lists {sorted(names)!r}"
    assert over not in names and under not in names, (
        f"ListChannels shows a refused channel: {sorted(names & {over, under})!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
