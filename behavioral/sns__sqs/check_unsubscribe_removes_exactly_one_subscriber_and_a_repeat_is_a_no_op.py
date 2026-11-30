"""unsubscribe-removes-exactly-one-subscriber-and-a-repeat-is-a-no-op."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "unsubscribe-removes-exactly-one-subscriber-and-a-repeat-is-a-no-op"

GROUP = "subscriber-count"

SERVICES = ["sns", "sqs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Unsubscribing one of two SQS subscribers drops the topic's listing to the other ARN and the
    account-wide SQS count to one; GetSubscriptionAttributes on the removed ARN then raises NotFound
    with its exact message, and a second Unsubscribe on it changes nothing further.
    """
    topic = _make_topic(ctx)
    a = _subscribe(ctx, topic, "sqs", _make_queue(ctx)["arn"])
    b = _subscribe(ctx, topic, "sqs", _make_queue(ctx)["arn"])
    _poll(lambda: _by_topic(ctx, topic), lambda s: len(s) == 2,
          description="the topic lists its 2 subscriptions")
    sns = ctx.client("sns")
    sns.unsubscribe(SubscriptionArn=a)
    left = _poll(lambda: _by_topic(ctx, topic), lambda s: len(s) < 2,
                 description="the topic lists fewer than 2 subscriptions")
    assert [s["SubscriptionArn"] for s in left] == [b], (
        f"after unsubscribing {a!r}, the topic lists {[s['SubscriptionArn'] for s in left]!r}, "
        f"expected only {b!r}"
    )
    assert _sqs_count(_subscriptions_of(ctx, [topic])) == 1, (
        f"the account-wide SQS count is {_sqs_count(_subscriptions_of(ctx, [topic]))!r}, expected 1"
    )
    got = _error(lambda: sns.get_subscription_attributes(SubscriptionArn=a))
    assert got == ("NotFound", "Subscription does not exist"), (
        f"GetSubscriptionAttributes on the removed subscription raised {got!r}"
    )
    resp = sns.unsubscribe(SubscriptionArn=a)
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"a repeat Unsubscribe should succeed idempotently, got {resp['ResponseMetadata']!r}"
    )
    after_repeat = _by_topic(ctx, topic)
    assert [s["SubscriptionArn"] for s in after_repeat] == [b], (
        f"a repeat Unsubscribe should change nothing, but the topic now lists "
        f"{[s['SubscriptionArn'] for s in after_repeat]!r}, expected only {b!r}"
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


def _error(fn) -> tuple[str, str]:
    """The AWS (Code, Message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: a target accepting
    input real AWS rejects is the strongest signal there is.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _make_topic(ctx, *, region=None, fifo=False) -> str:
    """A topic under ctx.unique_name, deleted on cleanup. Returns its ARN."""
    sns = ctx.client("sns", region=region)
    name = ctx.unique_name("sim2real-scn-subtopic-") + (".fifo" if fifo else "")
    attrs = {"FifoTopic": "true"} if fifo else {}
    arn = sns.create_topic(
        Name=name, Attributes=attrs,
        Tags=[{"Key": "sim2real", "Value": "sns-sqs-unsubscribe"}],
    )["TopicArn"]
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
    url = sqs.create_queue(
        QueueName=name, Attributes=attrs, tags={"sim2real": "sns-sqs-unsubscribe"},
    )["QueueUrl"]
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

    The account is shared with concurrent checks, so an unfiltered account-wide count is a
    snapshot of who else is running. Narrowing to our own topics keeps the expected number a
    property of the query, while still exercising the account-wide listing filtered by protocol.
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
