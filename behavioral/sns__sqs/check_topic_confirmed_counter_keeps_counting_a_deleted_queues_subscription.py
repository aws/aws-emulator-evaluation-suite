"""topic-confirmed-counter-keeps-counting-a-deleted-queues-subscription."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-confirmed-counter-keeps-counting-a-deleted-queues-subscription"

GROUP = "subscriber-count"

SERVICES = ["sns", "sqs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTopicAttributes' SubscriptionsConfirmed counts subscriptions, not live endpoints: deleting a
    subscribed queue leaves the count unchanged, while unsubscribing moves it within the same window.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_GetTopicAttributes.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic = _make_topic(ctx)
    queues = [_make_queue(ctx) for _ in range(3)]
    subs = [_subscribe(ctx, topic, q["arn"]) for q in queues]

    def confirmed() -> str:
        return sns.get_topic_attributes(TopicArn=topic)["Attributes"]["SubscriptionsConfirmed"]

    _poll(confirmed, lambda c: c == "3", description="SubscriptionsConfirmed counts three SQS subscribers")

    # Control: unsubscribing is what moves the counter, and how long it takes here is L.
    started = time.monotonic()
    sns.unsubscribe(SubscriptionArn=subs[2])
    _poll(confirmed, lambda c: c == "2", description="SubscriptionsConfirmed drops to 2 after Unsubscribe")
    latency = time.monotonic() - started

    sqs.delete_queue(QueueUrl=queues[1]["url"])
    _poll(lambda: _queue_lookup_code(sqs, queues[1]["name"]),
          lambda c: c == "AWS.SimpleQueueService.NonExistentQueue",
          description="the deleted queue stops resolving")

    # An absence window calibrated on the control: at least 3x the latency Unsubscribe needed.
    window = max(15.0, 3.0 * latency)
    reads: list[str] = []
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        reads.append(confirmed())
        if reads[-1] != "2":
            break
        time.sleep(3.0)
    assert reads and set(reads) == {"2"}, (
        f"over {window:.0f}s after the queue was deleted SubscriptionsConfirmed read {reads!r}; the "
        f"subscription outlives its endpoint, so the counter must hold at 2 (Unsubscribe moved it "
        f"in {latency:.0f}s)"
    )
    attrs = sns.get_subscription_attributes(SubscriptionArn=subs[1])["Attributes"]
    assert (attrs["Endpoint"], attrs["PendingConfirmation"]) == (queues[1]["arn"], "false"), (
        f"the orphaned subscription reads Endpoint={attrs['Endpoint']!r} "
        f"PendingConfirmation={attrs['PendingConfirmation']!r}"
    )

    # Unsubscribing the orphan is what finally removes it from the count.
    sns.unsubscribe(SubscriptionArn=subs[1])
    _poll(confirmed, lambda c: c == "1",
          description="SubscriptionsConfirmed drops to 1 once the orphan is unsubscribed")


def _queue_lookup_code(sqs, name: str) -> str:
    try:
        sqs.get_queue_url(QueueName=name)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result); raises naming the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _make_topic(ctx) -> str:
    """A topic under ctx.unique_name, deleted on cleanup. Returns its ARN."""
    sns = ctx.client("sns")
    arn = sns.create_topic(Name=ctx.unique_name("sim2real-scn-subtopic-"),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    return arn


def _make_queue(ctx, *, allow_topic=None) -> dict:
    """A queue under ctx.unique_name, deleted on cleanup. Returns {"url", "arn", "name"}.

    With ``allow_topic`` the queue policy grants sns.amazonaws.com SendMessage scoped to that topic.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-scn-subq-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    if allow_topic:
        sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "sns.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": allow_topic}},
            }],
        })})
    return {"url": url, "arn": arn, "name": name}


def _subscribe(ctx, topic_arn: str, endpoint: str, **attributes) -> str:
    """Subscribe an SQS endpoint and register the unsubscribe. Returns the SubscriptionArn."""
    sns = ctx.client("sns")
    kw = {"Attributes": attributes} if attributes else {}
    arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=endpoint,
                        ReturnSubscriptionArn=True, **kw)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=arn), "NotFound"))
    return arn


def _receive(sqs, url: str) -> list[dict]:
    """One long-poll receive whose messages are deleted; returns them."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                               MessageAttributeNames=["All"]).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return msgs


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
