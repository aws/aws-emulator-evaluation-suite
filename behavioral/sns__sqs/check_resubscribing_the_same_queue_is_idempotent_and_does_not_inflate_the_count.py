"""resubscribing-the-same-queue-is-idempotent-and-does-not-inflate-the-count."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "resubscribing-the-same-queue-is-idempotent-and-does-not-inflate-the-count"

GROUP = "subscriber-count"

SERVICES = ["sns", "sqs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Resubscribing the same (topic, protocol, endpoint) triple is idempotent: it returns the
    existing SubscriptionArn and leaves the subscriber count unchanged, and a publish issued
    after the repeat call still reaches each queue exactly once, never twice.
    """
    topic = _make_topic(ctx)
    queues = [_make_queue(ctx, allow_topic=topic) for _ in range(2)]
    first = [_subscribe(ctx, topic, "sqs", q["arn"]) for q in queues]
    again = [ctx.client("sns").subscribe(TopicArn=topic, Protocol="sqs", Endpoint=q["arn"])
             ["SubscriptionArn"] for q in queues]
    assert again == first, (
        f"re-subscribing returned {again!r}, expected the original SubscriptionArns {first!r}"
    )
    listed = _poll(lambda: _by_topic(ctx, topic), lambda s: len(s) >= 2,
                   description="the topic lists its 2 subscriptions")
    assert sorted(s["SubscriptionArn"] for s in listed) == sorted(first), (
        f"after re-subscribing, the topic lists {[s['SubscriptionArn'] for s in listed]!r}, "
        f"expected exactly {sorted(first)!r}"
    )
    count = _sqs_count(_subscriptions_of(ctx, [topic]))
    assert count == 2, f"the SQS subscriber count after re-subscribing is {count!r}, expected 2"

    mid = ctx.client("sns").publish(TopicArn=topic, Message=ctx.unique_name("sim2real-scn-msg-"))[
        "MessageId"
    ]
    delivered = _count_deliveries(ctx, [q["url"] for q in queues])
    for q in queues:
        ids = delivered[q["url"]]
        assert ids == [mid], (
            f"queue {q['url']} received {ids!r} for the one publish issued after the idempotent "
            f"resubscribe, expected exactly one delivery carrying {mid!r}"
        )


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


def _error_code(fn) -> str:
    """The AWS error code fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: an emulator accepting
    input real AWS rejects is the strongest signal there is.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _make_topic(ctx, *, region=None, fifo=False) -> str:
    """A topic under ctx.unique_name, deleted on cleanup. Returns its ARN."""
    sns = ctx.client("sns", region=region)
    name = ctx.unique_name("sim2real-scn-subtopic-") + (".fifo" if fifo else "")
    attrs = {"FifoTopic": "true"} if fifo else {}
    arn = sns.create_topic(Name=name, Attributes=attrs)["TopicArn"]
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
    url = sqs.create_queue(QueueName=name, Attributes=attrs)["QueueUrl"]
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


def _all_subscriptions(ctx, *, region=None) -> list[dict]:
    """Every subscription ListSubscriptions reports in the region, PAGINATED (100 per page)."""
    out: list[dict] = []
    for page in ctx.client("sns", region=region).get_paginator("list_subscriptions").paginate():
        out.extend(page.get("Subscriptions") or [])
    return out


def _subscriptions_of(ctx, topics, *, region=None) -> list[dict]:
    """ListSubscriptions narrowed to topics this check created.

    The account-wide listing is shared with whatever else is running in this account, so
    narrowing to our own topics makes the expected number a property of the query -- the
    account-wide listing, filtered client-side by protocol.
    """
    wanted = set(topics)
    return [s for s in _all_subscriptions(ctx, region=region) if s.get("TopicArn") in wanted]


def _by_topic(ctx, topic_arn: str, *, region=None) -> list[dict]:
    """ListSubscriptionsByTopic, PAGINATED."""
    out: list[dict] = []
    pages = ctx.client("sns", region=region).get_paginator("list_subscriptions_by_topic")
    for page in pages.paginate(TopicArn=topic_arn):
        out.extend(page.get("Subscriptions") or [])
    return out


def _sqs_count(subs: list[dict]) -> int:
    """The task's derivation: subscribers whose Protocol is `sqs`."""
    return sum(1 for s in subs if s.get("Protocol") == "sqs")


def _count_deliveries(ctx, urls: list[str], *, min_hold_s=10.0, region=None) -> dict[str, list[str]]:
    """Drain every message arriving at each url, returning {url: [MessageId, ...]}.

    Once every url has received at least one message, the measured latency to that first hit
    becomes the window held open for a late duplicate (fixed-wait: 3x the observed delivery
    latency, floored at min_hold_s) rather than a guessed sleep.
    """
    sqs = ctx.client("sqs", region=region)
    got: dict[str, list[str]] = {u: [] for u in urls}
    t0 = time.monotonic()
    deadline = t0 + 90.0
    settled_at = None
    while time.monotonic() < deadline:
        for u in urls:
            resp = sqs.receive_message(QueueUrl=u, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                       MessageAttributeNames=["All"])
            for m in resp.get("Messages") or []:
                got[u].append(json.loads(m["Body"])["MessageId"])
                sqs.delete_message(QueueUrl=u, ReceiptHandle=m["ReceiptHandle"])
        if settled_at is None and all(got[u] for u in urls):
            latency = time.monotonic() - t0
            settled_at = time.monotonic()
            deadline = min(deadline, settled_at + max(3 * latency, min_hold_s))
    return got


def _drain(ctx, url: str, *, want: int, timeout_s=90.0, region=None) -> list[dict]:
    """Receive (and delete) until `want` messages arrived or the deadline passed; return them."""
    sqs = ctx.client("sqs", region=region)
    got: list[dict] = []
    deadline = time.monotonic() + timeout_s
    while len(got) < want and time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                   MessageAttributeNames=["All"])
        for m in resp.get("Messages") or []:
            got.append(m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
