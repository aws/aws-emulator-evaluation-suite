"""replay-delivers-only-archived-messages-the-subscription-filter-policy-admits."""
from __future__ import annotations

import json
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replay-delivers-only-archived-messages-the-subscription-filter-policy-admits"
GROUP = "archive"
SERVICES = ["sns"]

_SCENARIO = "sns-replay-filtered"


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise
    return run_undo


def _wait_for(read, done, *, seconds: float, what: str):
    """Read until ``done(value)``; raises with the last value once ``seconds`` pass."""
    end = time.monotonic() + seconds
    value = read()
    while not done(value):
        if time.monotonic() > end:
            raise AssertionError(f"{what}: still {value!r} after {seconds}s")
        time.sleep(2)
        value = read()
    return value


def _queue(ctx, sqs, topic_arn: str, tag: str) -> tuple[str, str]:
    """A FIFO queue only this topic may send to: (url, arn)."""
    name = ctx.unique_name(f"sim2real-rpf-{tag}-") + ".fifo"
    url = sqs.create_queue(QueueName=name, Attributes={"FifoQueue": "true"},
                           tags={"sim2real": _SCENARIO})["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda u=url: sqs.delete_queue(QueueUrl=u),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{name}"
    read = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    assert read.get("QueueArn") == arn, f"queue ARN read back as {read!r}, expected {arn!r}"
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})
    return url, arn


def _drain(sqs, url: str, into: list[str]) -> None:
    for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                 WaitTimeSeconds=2).get("Messages", []):
        into.append(m["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A replay sends a new subscription only the archived messages its FilterPolicy admits: the
    filtered queue gets the red message and never the blue one an unfiltered replay twin receives.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/message-archiving-and-replay-subscriber.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-rpf-") + ".fifo"
    topic = sns.create_topic(
        Name=name, Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
        Attributes={"FifoTopic": "true",
                    "ArchivePolicy": json.dumps({"MessageRetentionPeriod": "1"})})["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda a=topic: sns.delete_topic(TopicArn=a), "NotFound"))
    # An archiving topic refuses DeleteTopic, so archiving is switched off first (LIFO).
    ctx.on_cleanup(_gone_ok(lambda a=topic: sns.set_topic_attributes(
        TopicArn=a, AttributeName="ArchivePolicy", AttributeValue="{}"), "NotFound"))
    assert topic == f"arn:aws:sns:{ctx.region}:{ctx.account}:{name}", f"TopicArn {topic!r}"
    start = _wait_for(
        lambda: sns.get_topic_attributes(TopicArn=topic)["Attributes"].get("BeginningArchiveTime"),
        bool, seconds=60, what="BeginningArchiveTime of the archiving topic")
    try:
        datetime.strptime(start, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        raise AssertionError(
            f"BeginningArchiveTime {start!r} is not a UTC timestamp with milliseconds"
        ) from None

    red, blue = ctx.unique_name("sim2real-red-"), ctx.unique_name("sim2real-blue-")
    for body, colour in ((red, "red"), (blue, "blue")):
        sns.publish(TopicArn=topic, Message=body, MessageGroupId="palette",
                    MessageDeduplicationId=body,
                    MessageAttributes={"colour": {"DataType": "String", "StringValue": colour}})

    replay = json.dumps({"PointType": "Timestamp", "StartingPoint": start})
    subs = {}
    for tag, extra in (("filtered", {"FilterPolicy": json.dumps({"colour": ["red"]})}),
                       ("all", {})):
        url, qarn = _queue(ctx, sqs, topic, tag)
        sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=qarn,
                            ReturnSubscriptionArn=True,
                            Attributes={"RawMessageDelivery": "true", "ReplayPolicy": replay,
                                        **extra})["SubscriptionArn"]
        ctx.on_cleanup(_gone_ok(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
        assert sub.startswith(topic + ":"), f"SubscriptionArn {sub!r} is not under the topic"
        subs[tag] = (sub, url)

    seen: dict[str, list[str]] = {"filtered": [], "all": []}
    end = time.monotonic() + 180
    while not ({red, blue} <= set(seen["all"]) and red in seen["filtered"]):
        if time.monotonic() > end:
            raise AssertionError(f"the replays did not deliver within 180s: {seen!r}")
        for tag, (_, url) in subs.items():
            _drain(sqs, url, seen[tag])

    for tag, (sub, _) in subs.items():
        _wait_for(lambda s=sub: sns.get_subscription_attributes(
            SubscriptionArn=s)["Attributes"].get("ReplayStatus"),
            lambda v: v == "Completed", seconds=120, what=f"ReplayStatus of the {tag} replay")

    # A live red message in the same group arrives after every archived one in FIFO order, so
    # once it is seen nothing archived is still on its way to the filtered queue.
    live = ctx.unique_name("sim2real-live-")
    sns.publish(TopicArn=topic, Message=live, MessageGroupId="palette",
                MessageDeduplicationId=live,
                MessageAttributes={"colour": {"DataType": "String", "StringValue": "red"}})
    end = time.monotonic() + 120
    while live not in seen["filtered"]:
        if time.monotonic() > end:
            raise AssertionError(f"the live red message never reached the filtered queue: {seen!r}")
        _drain(sqs, subs["filtered"][1], seen["filtered"])
    assert blue not in seen["filtered"], (
        f"the replay delivered the blue message the filter policy excludes: {seen['filtered']!r}"
    )
    assert set(seen["filtered"]) == {red, live}, (
        f"the filtered queue received {seen['filtered']!r}, expected only {[red, live]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
