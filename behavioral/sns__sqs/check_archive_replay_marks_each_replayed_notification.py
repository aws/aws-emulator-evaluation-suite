"""archive-replay-marks-each-replayed-notification."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archive-replay-marks-each-replayed-notification"
GROUP = "archive-replay"
SERVICES = ['sns', 'sqs']


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A subscription replaying a FIFO topic's archive receives the archived message with
    Replayed true, then a message published after the replay without it.
    """
    sns = ctx.client("sns")
    topic = _create_topic(ctx, "sim2real-behav-sns-replayed-", fifo=True,
                          attributes={"ArchivePolicy": json.dumps({"MessageRetentionPeriod": "1"})})
    url, arn = _create_queue(ctx, "sim2real-behav-sns-replayed-q-", [topic], fifo=True)
    archived = ctx.unique_name("sim2real-archived-")
    sns.publish(TopicArn=topic, Message=archived, MessageGroupId="g", MessageDeduplicationId="d-archived")
    start = sns.get_topic_attributes(TopicArn=topic)["Attributes"]["BeginningArchiveTime"]
    sub = _subscribe(ctx, topic, arn, {"ReplayPolicy": json.dumps({"PointType": "Timestamp", "StartingPoint": start})})

    first = _receive(ctx, url, lambda seen: bool(seen))
    assert first, "the archived message was never replayed to the new subscription"
    envelope = json.loads(first[0]["Body"])
    assert envelope.get("Message") == archived, f"the first delivery was {envelope!r}"
    assert envelope.get("Replayed") == "true", f"a replayed notification must carry Replayed=true; got {envelope!r}"

    deadline = time.monotonic() + 120
    while sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"].get("ReplayStatus") != "Completed":
        assert time.monotonic() < deadline, "the replay never reported ReplayStatus Completed"
        time.sleep(3)
    live = ctx.unique_name("sim2real-live-")
    sns.publish(TopicArn=topic, Message=live, MessageGroupId="g", MessageDeduplicationId="d-live")
    later = [json.loads(m["Body"]) for m in _receive(ctx, url, lambda seen: bool(seen))]
    assert [e.get("Message") for e in later] == [live], f"after the replay the queue received {later!r}"
    assert later[0].get("Replayed") is None, f"a live notification is not replayed; got {later[0]!r}"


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


def _create_topic(ctx, prefix: str, *, fifo: bool = False, attributes: dict | None = None) -> str:
    """Create a tagged topic and register its delete (an archive policy is cleared first)."""
    sns = ctx.client("sns")
    name = ctx.unique_name(prefix) + (".fifo" if fifo else "")
    attrs = dict(attributes or {})
    if fifo:
        attrs["FifoTopic"] = "true"
    arn = sns.create_topic(Name=name, Attributes=attrs,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]

    def _delete(a=arn) -> None:
        if "ArchivePolicy" in attrs:
            _teardown(lambda: sns.set_topic_attributes(
                TopicArn=a, AttributeName="ArchivePolicy", AttributeValue="{}"), "NotFound")()
        _teardown(lambda: sns.delete_topic(TopicArn=a), "NotFound")()

    ctx.on_cleanup(_delete)
    return arn


def _create_queue(ctx, prefix: str, topic_arns: list[str], *, fifo: bool = False,
                  attributes: dict | None = None) -> tuple[str, str]:
    """(url, arn) of a queue whose policy lets exactly ``topic_arns`` send to it."""
    sqs = ctx.client("sqs")
    attrs = dict(attributes or {})
    name = ctx.unique_name(prefix)
    if fifo:
        name += ".fifo"
        attrs["FifoQueue"] = "true"
    url = sqs.create_queue(QueueName=name, Attributes=attrs, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arns}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _subscribe(ctx, topic_arn: str, queue_arn: str, attributes: dict | None = None) -> str:
    """Subscribe the queue and register the unsubscribe; returns the subscription ARN."""
    sns = ctx.client("sns")
    arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes=attributes or {}, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.unsubscribe(SubscriptionArn=a), "NotFound"))
    return arn


def _receive(ctx, queue_url: str, want, *, timeout_s: float = 120.0) -> list[dict]:
    """Every message received (and deleted) until ``want(messages)`` holds or the time is up."""
    sqs = ctx.client("sqs")
    seen: list[dict] = []
    deadline = time.monotonic() + timeout_s
    while not want(seen) and time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                   MessageAttributeNames=["All"], AttributeNames=["All"])
        for msg in resp.get("Messages", []):
            seen.append(msg)
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
