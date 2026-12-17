"""publish-above-the-default-size-rejected-until-maximum-message-size-is-raised-for-a-firehose-subscription."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = ("publish-above-the-default-size-rejected-until-maximum-message-size-is-raised-for-a-"
         "firehose-subscription")
GROUP = "firehose-delivery"
SERVICES = ["firehose", "s3", "sns"]

_TAGS = [{"Key": "sim2real", "Value": "large-message-firehose"}]
_ONE_MIB = 1048576
_PAYLOAD_BYTES = 300 * 1024


def _undo(fn, *gone_codes: str):
    """Cleanup calling ``fn``; only the resource's own not-found codes count as done."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal_of(fn) -> tuple[str, str]:
    """(code, message) of the refusal; a call that goes through raises with what it returned."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _wipe(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _service_role(ctx, iam, principal: str, actions: list[str], resources: list[str]) -> str:
    name = ctx.unique_name("sim2real-xsvc-big-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected form: {arn!r}"
    )
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resources}]}
    iam.put_role_policy(RoleName=name, PolicyName="use", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="use"),
                         "NoSuchEntity"))
    return arn


def _subscriber(ctx, iam, sts, topic: str, feeder: str):
    """An SNS client for an identity of this account allowed to Subscribe and to pass ``feeder``."""
    name = ctx.unique_name("sim2real-xsvc-big-sub-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned a subscriber role ARN of unexpected form: {arn!r}"
    )
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["sns:Subscribe", "sns:Unsubscribe"], "Resource": topic},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": feeder},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="subscribe", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="subscribe"),
                         "NoSuchEntity"))
    # A role created moments ago is retried until STS lets this account assume it.
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=arn, RoleSessionName="subscriber")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    return ctx.client("sns", creds={"aws_access_key_id": got["AccessKeyId"],
                                    "aws_secret_access_key": got["SecretAccessKey"],
                                    "aws_session_token": got["SessionToken"]})


def _retire_stream(fh, name: str) -> None:
    try:
        fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} still present 240 s after its delete")


def _active_stream(ctx, fh, role_arn: str, bucket: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-big-")
    dest = {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "Prefix": "messages/",
        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0},
        "CompressionFormat": "UNCOMPRESSED",
    }
    # The new role is retried on its first use until IAM has propagated it to Firehose.
    for attempt in range(10):
        try:
            arn = fh.create_delivery_stream(
                DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=dest, Tags=_TAGS)["DeliveryStreamARN"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda n=name: _retire_stream(fh, n))
    assert re.fullmatch(rf"arn:aws[a-z-]*:firehose:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"deliverystream/{re.escape(name)}", arn), f"stream ARN {arn!r}"
    deadline = time.monotonic() + 300
    while True:
        status = fh.describe_delivery_stream(DeliveryStreamName=name)[
            "DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return arn
        assert status == "CREATING", f"stream reached {status!r}, expected ACTIVE"
        assert time.monotonic() < deadline, "stream not ACTIVE within 300 s"
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "concern:representation", "plane:control", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """A topic leaves MaximumMessageSize out until it is set and refuses a 300 KiB publish; set to
    1 MiB with only a Firehose subscription, it reports the value and the same publish reaches S3.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/large-message-payloads.html
    """
    s3, iam = ctx.client("s3"), ctx.client("iam")
    fh, sns = ctx.client("firehose"), ctx.client("sns")

    bucket = ctx.unique_name("sim2real-xsvc-big-").lower()
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_undo(lambda: _wipe(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})

    writer = _service_role(ctx, iam, "firehose.amazonaws.com",
                           ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                            "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
                           [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"])
    stream_arn = _active_stream(ctx, fh, writer, bucket)
    feeder = _service_role(ctx, iam, "sns.amazonaws.com",
                           ["firehose:PutRecord", "firehose:PutRecordBatch",
                            "firehose:DescribeDeliveryStream"], [stream_arn])

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-big-"), Tags=_TAGS)["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:[\w-]+",
                        topic), f"topic ARN {topic!r}"
    caller = _subscriber(ctx, iam, ctx.client("sts"), topic, feeder)
    # The subscriber's new policy and session are retried until IAM and STS propagate them.
    for attempt in range(10):
        try:
            sub = caller.subscribe(
                TopicArn=topic, Protocol="firehose", Endpoint=stream_arn,
                Attributes={"SubscriptionRoleArn": feeder, "RawMessageDelivery": "true"},
                ReturnSubscriptionArn=True)["SubscriptionArn"]
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AuthorizationError", "InvalidClientTokenId") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_undo(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    assert sub.startswith(f"{topic}:"), f"subscription ARN {sub!r} is not under the topic"

    attrs = sns.get_topic_attributes(TopicArn=topic)["Attributes"]
    assert attrs["TopicArn"] == topic, f"GetTopicAttributes TopicArn {attrs['TopicArn']!r}"
    assert "MaximumMessageSize" not in attrs, (
        f"MaximumMessageSize returned before it was set: {attrs['MaximumMessageSize']!r}"
    )

    head = f"{CHECK} "
    payload = head + "q" * (_PAYLOAD_BYTES - len(head))
    refused = _refusal_of(lambda: sns.publish(TopicArn=topic, Message=payload))
    assert refused == ("InvalidParameter", "Invalid parameter: Message too long"), (
        f"oversized publish refusal {refused!r}"
    )

    sns.set_topic_attributes(TopicArn=topic, AttributeName="MaximumMessageSize",
                             AttributeValue=str(_ONE_MIB))
    attrs = sns.get_topic_attributes(TopicArn=topic)["Attributes"]
    assert attrs.get("MaximumMessageSize") == str(_ONE_MIB), (
        f"MaximumMessageSize after setting it: {attrs.get('MaximumMessageSize')!r}"
    )

    message_id = sns.publish(TopicArn=topic, Message=payload)["MessageId"]
    assert re.fullmatch(r"[0-9a-f-]{36}", message_id), f"MessageId {message_id!r}"

    left = ctx.time_left()
    budget = 300.0 if left is None else max(30.0, min(300.0, left - 120))
    deadline = time.monotonic() + budget
    while True:
        keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Prefix="messages/") for o in page.get("Contents", [])]
        if keys:
            break
        assert time.monotonic() < deadline, f"no message reached the bucket in {budget} s"
        time.sleep(2)
    assert len(keys) == 1, f"expected one delivered object, got {len(keys)}"
    body = s3.get_object(Bucket=bucket, Key=keys[0])["Body"].read().decode()
    assert body == payload, (
        f"delivered {len(body)} bytes starting {body[:80]!r}; expected exactly the one "
        f"{len(payload)}-byte message published after the size was raised"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
