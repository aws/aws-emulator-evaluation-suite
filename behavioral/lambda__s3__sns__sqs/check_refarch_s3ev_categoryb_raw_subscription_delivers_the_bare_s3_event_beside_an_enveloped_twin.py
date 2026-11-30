"""refarch-s3ev-categoryb-raw-subscription-delivers-the-bare-s3-event-beside-an-enveloped-twin."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-s3ev-categoryb-raw-subscription-delivers-the-bare-s3-event-beside-an-enveloped-twin"
GROUP = "s3-event-notifications"
SERVICES = ['s3', 'sns', 'sqs']

#: Arming a notification configuration has a long upper tail; polled to the condition.
_DELIVERY_DEADLINE_S = 600.0


@tags("axis:happy-path", "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """With RawMessageDelivery on one of two queue subscriptions to the CategoryB/ topic, that queue
    receives the S3 event JSON itself while its twin receives it inside an SNS Notification envelope.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-large-payload-raw-message-delivery.html
    """
    bucket = _make_bucket(ctx)
    topic = _make_topic(ctx, bucket)
    sns = ctx.client("sns")
    raw_url, raw_arn = _queue(ctx, topic, "raw")
    env_url, env_arn = _queue(ctx, topic, "env")
    raw_sub = _subscribe(ctx, topic, raw_arn)
    _subscribe(ctx, topic, env_arn)
    sns.set_subscription_attributes(SubscriptionArn=raw_sub, AttributeName="RawMessageDelivery",
                                    AttributeValue="true")
    attrs = sns.get_subscription_attributes(SubscriptionArn=raw_sub)["Attributes"]
    assert attrs["RawMessageDelivery"] == "true", f"the raw subscription reads {attrs!r}"

    _install(ctx, bucket, {"TopicConfigurations": [{
        "Id": "SampleSnsNotification",
        "Events": ["s3:ObjectCreated:*"],
        "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "CategoryB/"}]}},
        "TopicArn": topic,
    }]})
    s3 = ctx.client("s3")
    end = time.monotonic() + _DELIVERY_DEADLINE_S
    raw: dict[str, dict] = {}
    env: dict[str, dict] = {}
    rnd = 0
    while True:
        rnd += 1
        key = f"CategoryB/test{rnd}.csv"
        s3.put_object(Bucket=bucket, Key=key, Body=b"id,name\n2,beta\n")
        raw.update(_bodies_by_key(ctx, raw_url))
        env.update(_bodies_by_key(ctx, env_url))
        common = sorted(set(raw) & set(env))
        if common:
            break
        if time.monotonic() >= end:
            raise AssertionError(
                f"no uploaded key reached both queues within {_DELIVERY_DEADLINE_S}s: raw saw "
                f"{sorted(raw)!r}, enveloped saw {sorted(env)!r}"
            )

    key = common[0]
    bare, wrapped = raw[key], env[key]
    assert "Type" not in bare and "TopicArn" not in bare and "Message" not in bare, (
        f"the raw subscription's body for {key!r} carries SNS envelope fields: {sorted(bare)!r}"
    )
    assert bare["Records"][0]["s3"]["bucket"]["name"] == bucket, (
        f"the raw body's record names bucket {bare['Records'][0]['s3']['bucket']['name']!r}, not {bucket!r}"
    )
    assert (wrapped["Type"], wrapped["TopicArn"]) == ("Notification", topic), (
        f"the enveloped twin's body for {key!r} reads Type={wrapped.get('Type')!r} "
        f"TopicArn={wrapped.get('TopicArn')!r}, expected ('Notification', {topic!r})"
    )
    inner = json.loads(wrapped["Message"])
    assert inner == bare, (
        "the envelope's Message must be exactly the event the raw subscription received; "
        f"raw keys {sorted(bare)!r}, enveloped Message keys {sorted(inner)!r}"
    )


def _queue(ctx, topic: str, label: str) -> tuple[str, str]:
    """A tagged queue the topic may send to; returns (url, arn)."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-refarch-s3ev-{label}-"),
                           tags={"sim2real:managed": "true"})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})
    return url, arn


def _subscribe(ctx, topic: str, queue_arn: str) -> str:
    sns = ctx.client("sns")
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn)["SubscriptionArn"]
    ctx.on_cleanup(lambda: sns.unsubscribe(SubscriptionArn=sub))
    return sub


def _event_of(body: dict) -> dict:
    """The S3 event a body carries: the body itself when raw, its Message when enveloped."""
    if body.get("Type") == "Notification" and "Message" in body:
        return json.loads(body["Message"])
    return body


def _bodies_by_key(ctx, url: str) -> dict[str, dict]:
    """One receive round: each S3 object key seen mapped to the parsed message body carrying it.

    The s3:TestEvent sent when the configuration is installed carries no Records and is skipped.
    """
    sqs = ctx.client("sqs")
    out: dict[str, dict] = {}
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    for msg in resp.get("Messages") or []:
        body = json.loads(msg["Body"])
        for rec in _event_of(body).get("Records") or []:
            out[rec["s3"]["object"]["key"]] = body
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _make_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-refarch-s3ev-")
    kwargs: dict = {"Bucket": name}
    # us-east-1 is S3's default location and rejects an explicit LocationConstraint naming
    # itself, so it is the one region that must omit it.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [
        {"Key": "sim2real:managed", "Value": "true"}]})
    return name


def _drop_bucket(ctx, name: str) -> None:
    """Teardown: empty and delete the bucket; only NoSuchBucket means it is already gone."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_topic(ctx, bucket: str) -> str:
    """An SNS topic whose policy lets S3 in *bucket* publish to it."""
    sns = ctx.client("sns")
    arn = sns.create_topic(Name=ctx.unique_name("sim2real-refarch-s3ev-t-"),
                           Tags=[{"Key": "sim2real:managed", "Value": "true"}])["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=arn))
    sns.set_topic_attributes(TopicArn=arn, AttributeName="Policy", AttributeValue=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sns:Publish",
            "Resource": arn,
            "Condition": {"ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"}},
        }],
    }))
    return arn


def _install(ctx, bucket: str, config: dict, *, deadline_s: float = 90.0) -> None:
    """Put the configuration, retrying while S3's validation still reads the old topic policy."""
    s3 = ctx.client("s3")
    end = time.monotonic() + deadline_s
    while True:
        try:
            s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration=config)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgument" or time.monotonic() >= end:
                raise
            time.sleep(3.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
