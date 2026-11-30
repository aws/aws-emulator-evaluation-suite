"""the-same-queue-subscribed-to-two-topics-is-counted-separately-under-each."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "the-same-queue-subscribed-to-two-topics-is-counted-separately-under-each"

GROUP = "subscriber-count"

SERVICES = ["sns", "sqs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The same SQS queue subscribed to two different topics is two independent, separately
    counted subscriptions; unsubscribing one leaves the other's count and listing untouched.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Subscribe.html
    """
    topic_a = _make_topic(ctx)
    topic_b = _make_topic(ctx)
    queue = _make_queue(ctx)
    sub_a = _subscribe(ctx, topic_a, "sqs", queue["arn"])
    sub_b = _subscribe(ctx, topic_b, "sqs", queue["arn"])
    assert sub_a != sub_b, (
        f"subscribing the same queue to two different topics should mint two distinct "
        f"SubscriptionArns, got the same one {sub_a!r} for both"
    )
    assert sub_a.startswith(f"{topic_a}:") and sub_b.startswith(f"{topic_b}:"), (
        f"each SubscriptionArn should extend its own topic's ARN, got {sub_a!r} under {topic_a!r} "
        f"and {sub_b!r} under {topic_b!r}"
    )

    by_a = _poll(lambda: _by_topic(ctx, topic_a), lambda s: len(s) == 1,
                 description="topic A lists its 1 subscription")
    by_b = _poll(lambda: _by_topic(ctx, topic_b), lambda s: len(s) == 1,
                 description="topic B lists its 1 subscription")
    assert [s["SubscriptionArn"] for s in by_a] == [sub_a], (
        f"topic A lists {[s['SubscriptionArn'] for s in by_a]!r}, expected only {sub_a!r}"
    )
    assert [s["SubscriptionArn"] for s in by_b] == [sub_b], (
        f"topic B lists {[s['SubscriptionArn'] for s in by_b]!r}, expected only {sub_b!r}"
    )
    count_a = _sqs_count(_subscriptions_of(ctx, [topic_a]))
    count_b = _sqs_count(_subscriptions_of(ctx, [topic_b]))
    assert (count_a, count_b) == (1, 1), (
        f"per-topic SQS counts are {(count_a, count_b)!r}, expected (1, 1): the same queue "
        f"endpoint must not be deduplicated across different topics"
    )

    sns = ctx.client("sns")
    sns.unsubscribe(SubscriptionArn=sub_a)
    left_a = _poll(lambda: _by_topic(ctx, topic_a), lambda s: len(s) == 0,
                   description="topic A lists no subscriptions")
    assert left_a == [], f"after unsubscribing {sub_a!r}, topic A still lists {left_a!r}"
    still_b = _by_topic(ctx, topic_b)
    assert [s["SubscriptionArn"] for s in still_b] == [sub_b], (
        f"unsubscribing topic A's subscription should not affect topic B, which lists "
        f"{[s['SubscriptionArn'] for s in still_b]!r}, expected {[sub_b]!r}"
    )
    assert _sqs_count(_subscriptions_of(ctx, [topic_b])) == 1, (
        f"topic B's SQS count after unsubscribing topic A's subscription is "
        f"{_sqs_count(_subscriptions_of(ctx, [topic_b]))!r}, expected 1 (unchanged)"
    )



# ===== helpers =====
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
    url = sqs.create_queue(QueueName=name, Attributes=attrs,
                           tags={"sim2real": CHECK})["QueueUrl"]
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

    The account-wide listing may carry concurrent subscriptions this check did not create, so
    narrowing to our own topics keeps the expected count a property of the topics, not of the
    account.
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
