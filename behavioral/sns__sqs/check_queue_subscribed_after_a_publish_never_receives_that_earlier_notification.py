"""queue-subscribed-after-a-publish-never-receives-that-earlier-notification."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-subscribed-after-a-publish-never-receives-that-earlier-notification"

GROUP = "subscriber-delivery"

SERVICES = ["sns", "sqs"]

_DELIVERY_DEADLINE_S = 120.0


@tags("axis:negative-delivery", "cap:c1", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A standard topic fans out only to the subscriptions that exist at publish time: a queue
    subscribed afterwards receives the next publish but never the notification sent before it joined.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-sqs-as-subscriber.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic = _make_topic(ctx)
    early = _make_queue(ctx, allow_topic=topic)
    late = _make_queue(ctx, allow_topic=topic)
    _subscribe(ctx, topic, early["arn"])

    # Positive control on the same wiring: the existing subscriber receives a publish; L is its latency.
    before: set[str] = set()
    early_seen: set[str] = set()
    started = time.monotonic()
    while not (early_seen & before):
        if time.monotonic() - started > _DELIVERY_DEADLINE_S:
            raise AssertionError(f"the existing subscriber received none of {sorted(before)!r}")
        before.add(sns.publish(TopicArn=topic, Message=ctx.unique_name("sim2real-before-"))["MessageId"])
        early_seen |= {json.loads(m["Body"])["MessageId"] for m in _receive(sqs, early["url"])}
    latency = time.monotonic() - started

    _subscribe(ctx, topic, late["arn"])

    # The late subscriber is live: a fresh publish reaches both queues.
    after: set[str] = set()
    late_seen: set[str] = set()
    deadline = time.monotonic() + _DELIVERY_DEADLINE_S
    while not (late_seen & early_seen & after):
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no publish after the second Subscribe reached both queues; sent {sorted(after)!r}, "
                f"late queue saw {sorted(late_seen)!r}"
            )
        after.add(sns.publish(TopicArn=topic, Message=ctx.unique_name("sim2real-after-"))["MessageId"])
        early_seen |= {json.loads(m["Body"])["MessageId"] for m in _receive(sqs, early["url"])}
        late_seen |= {json.loads(m["Body"])["MessageId"] for m in _receive(sqs, late["url"])}

    # Keep reading the late queue for at least 3x the control's latency before judging the absence.
    window = max(10.0, 3.0 * latency)
    hold = time.monotonic() + window
    while time.monotonic() < hold:
        late_seen |= {json.loads(m["Body"])["MessageId"] for m in _receive(sqs, late["url"])}
    assert late_seen & before == set(), (
        f"the queue subscribed after {len(before)} earlier publish(es) received "
        f"{sorted(late_seen & before)!r}; SNS delivers only to subscriptions present at publish time"
    )
    assert late_seen <= after, (
        f"the late queue received MessageIds nobody published after it subscribed: "
        f"{sorted(late_seen - after)!r}"
    )
    # Second independent observable: the queue's own depth, not just our receives, confirms nothing
    # from the earlier publishes is still sitting undelivered. The approximate counts settle
    # eventually, so poll them to zero, draining (and grading) whatever still arrives meanwhile.
    settle = time.monotonic() + _DELIVERY_DEADLINE_S
    while True:
        attrs = sqs.get_queue_attributes(
            QueueUrl=late["url"],
            AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
        )["Attributes"]
        depth = int(attrs["ApproximateNumberOfMessages"]) + int(attrs["ApproximateNumberOfMessagesNotVisible"])
        if depth == 0 or time.monotonic() > settle:
            break
        late_seen |= {json.loads(m["Body"])["MessageId"] for m in _receive(sqs, late["url"])}
    assert late_seen & before == set(), (
        f"the queue subscribed after {len(before)} earlier publish(es) received "
        f"{sorted(late_seen & before)!r}; SNS delivers only to subscriptions present at publish time"
    )
    assert depth == 0, (
        f"the late queue still reports depth {depth} after a {window:.0f}s hold with nothing left "
        f"to receive; expected 0"
    )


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
