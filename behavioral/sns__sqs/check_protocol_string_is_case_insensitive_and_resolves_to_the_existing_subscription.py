"""protocol-string-is-case-insensitive-and-resolves-to-the-existing-subscription."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "protocol-string-is-case-insensitive-and-resolves-to-the-existing-subscription"

GROUP = "subscriber-count"

SERVICES = ["sns", "sqs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Subscribe normalises the protocol string: `Protocol="SQS"` resolves to the existing
    lower-case `sqs` subscription rather than minting a second one, and every listing and read
    still reports `sqs`.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Subscribe.html
    """
    topic = _make_topic(ctx)
    q = _make_queue(ctx)
    lower = _subscribe(ctx, topic, "sqs", q["arn"])
    upper = ctx.client("sns").subscribe(TopicArn=topic, Protocol="SQS", Endpoint=q["arn"])["SubscriptionArn"]
    assert upper == lower, (
        f"Protocol='SQS' returned {upper!r}, expected the existing subscription {lower!r}"
    )
    listed = _poll(lambda: _by_topic(ctx, topic), lambda s: len(s) >= 1,
                   description="the topic lists its subscription")
    protocols = [(s["SubscriptionArn"], s["Protocol"]) for s in listed]
    assert protocols == [(lower, "sqs")], (
        f"the topic lists {protocols!r}, expected one subscription with Protocol 'sqs'"
    )
    attrs = ctx.client("sns").get_subscription_attributes(SubscriptionArn=lower)["Attributes"]
    assert attrs["Protocol"] == "sqs", f"GetSubscriptionAttributes reports {attrs['Protocol']!r}"


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _make_topic(ctx, *, region=None, fifo=False) -> str:
    """A topic under ctx.unique_name, deleted on cleanup. Returns its ARN."""
    sns = ctx.client("sns", region=region)
    name = ctx.unique_name("sim2real-scn-subtopic-") + (".fifo" if fifo else "")
    attrs = {"FifoTopic": "true"} if fifo else {}
    arn = sns.create_topic(Name=name, Attributes=attrs,
                            Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=arn))
    return arn


def _make_queue(ctx, *, region=None, fifo=False, allow_topic=None) -> dict:
    """A queue under ctx.unique_name, deleted on cleanup. Returns {"url", "arn"}.

    With `allow_topic`, the queue policy grants sns.amazonaws.com SendMessage scoped to that topic
    by aws:SourceArn -- the statement CDK's SqsSubscription synthesises, and what delivery needs.
    """
    sqs = ctx.client("sqs", region=region)
    name = ctx.unique_name("sim2real-scn-subq-") + (".fifo" if fifo else "")
    attrs = {"FifoQueue": "true"} if fifo else {}
    url = sqs.create_queue(QueueName=name, Attributes=attrs, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    if allow_topic:
        _allow_topic(ctx, url, arn, allow_topic, region=region)
    return {"url": url, "arn": arn}


def _allow_topic(ctx, url: str, queue_arn: str, topic_arn: str, *, region=None) -> None:
    """Grant the topic SendMessage on the queue, and poll until the policy reads back."""
    sqs = ctx.client("sqs", region=region)
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": policy})
    _poll(lambda: sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"])
          .get("Attributes", {}).get("Policy"),
          lambda p: bool(p) and topic_arn in p,
          description=f"queue policy on {queue_arn} names {topic_arn}")


def _subscribe(ctx, topic_arn: str, protocol: str, endpoint: str, *, region=None, **kw) -> str:
    """Subscribe and register the unsubscribe. Returns the SubscriptionArn.

    Unsubscribe is registered explicitly rather than left to DeleteTopic: measured on real AWS, a
    deleted topic's subscriptions keep appearing in ListSubscriptions for well over 90 s, so a
    topic-only teardown leaves the account-wide listing -- the very thing this suite derives from --
    carrying orphans into the next run.
    """
    sns = ctx.client("sns", region=region)
    arn = sns.subscribe(TopicArn=topic_arn, Protocol=protocol, Endpoint=endpoint, **kw)["SubscriptionArn"]
    if arn.startswith("arn:"):
        ctx.on_cleanup(lambda: sns.unsubscribe(SubscriptionArn=arn))
    return arn


def _by_topic(ctx, topic_arn: str, *, region=None) -> list[dict]:
    """ListSubscriptionsByTopic, PAGINATED."""
    out: list[dict] = []
    pages = ctx.client("sns", region=region).get_paginator("list_subscriptions_by_topic")
    for page in pages.paginate(TopicArn=topic_arn):
        out.extend(page.get("Subscriptions") or [])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
