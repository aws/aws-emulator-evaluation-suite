"""fifo-queue-subscription-to-a-standard-topic-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "fifo-queue-subscription-to-a-standard-topic-rejected"

GROUP = "subscription-rejected"

SERVICES = ["sns", "sqs"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A FIFO queue cannot subscribe to a standard topic: the refusal is an exact error and moves
    none of the topic's subscriber list or SubscriptionsConfirmed/Pending/Deleted counters, which
    stay isolated per topic. The positive control subscribes the identical queue to a FIFO topic.
    """
    std = _make_topic(ctx)
    fifo_topic = _make_topic(ctx, fifo=True)
    fq = _make_queue(ctx, fifo=True)
    sns = ctx.client("sns")

    before = _counters(ctx, std)
    assert before == {"confirmed": 0, "pending": 0, "deleted": 0}, (
        f"a freshly created topic must report all three counters at 0, got {before}"
    )

    code, message = _error(lambda: sns.subscribe(TopicArn=std, Protocol="sqs", Endpoint=fq["arn"]))
    assert code == "InvalidParameter", f"a FIFO queue subscribing to a standard topic raised {code!r}"
    assert message == (
        "Invalid parameter: Invalid parameter: Endpoint Reason: FIFO SQS Queues can not be "
        "subscribed to standard SNS topics"
    ), f"unexpected refusal message {message!r}"

    assert _by_topic(ctx, std) == [], f"the rejected call left {_by_topic(ctx, std)!r} on the topic"
    after = _counters(ctx, std)
    assert after == before, (
        f"the rejected Subscribe must not move SubscriptionsConfirmed/Pending/Deleted, got "
        f"{after}, expected {before}"
    )

    ok = _subscribe(ctx, fifo_topic, "sqs", fq["arn"])
    listed = _poll(lambda: _subscriptions_of(ctx, [std, fifo_topic]), lambda s: len(s) >= 1,
                   description="the control subscription is listed")
    assert [(s["TopicArn"], s["SubscriptionArn"]) for s in listed] == [(fifo_topic, ok)], (
        f"ListSubscriptions shows {[(s['TopicArn'], s['SubscriptionArn']) for s in listed]!r}"
    )
    fifo_after = _poll(lambda: _counters(ctx, fifo_topic), lambda c: c["confirmed"] == 1,
                        description="the FIFO topic's SubscriptionsConfirmed reaches 1", timeout_s=120.0)
    assert fifo_after == {"confirmed": 1, "pending": 0, "deleted": 0}, (
        f"the FIFO topic's counters after the control subscribe are {fifo_after}, expected "
        f"confirmed=1, pending=0, deleted=0"
    )
    assert _counters(ctx, std) == before, (
        f"a subscription made on a different topic must not move the standard topic's counters, "
        f"got {_counters(ctx, std)}, expected {before}"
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
    """The AWS (Error.Code, Error.Message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: an emulator accepting
    input real AWS rejects is the strongest signal there is.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _counters(ctx, topic_arn: str, *, region=None) -> dict:
    """GetTopicAttributes' SubscriptionsConfirmed/Pending/Deleted on `topic_arn`, as ints."""
    attrs = ctx.client("sns", region=region).get_topic_attributes(TopicArn=topic_arn)["Attributes"]
    return {
        "confirmed": int(attrs["SubscriptionsConfirmed"]),
        "pending": int(attrs["SubscriptionsPending"]),
        "deleted": int(attrs["SubscriptionsDeleted"]),
    }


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

    ListSubscriptions is account-wide, and the account is shared with concurrent checks, so an
    unnarrowed count is a snapshot of who else is running. Narrowing to our own topics makes the
    expected number a property of the query: the account-wide listing, filtered client-side by
    protocol.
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
