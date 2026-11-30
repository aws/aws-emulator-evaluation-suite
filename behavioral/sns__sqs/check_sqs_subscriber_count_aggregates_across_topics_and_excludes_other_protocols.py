"""sqs-subscriber-count-aggregates-across-topics-and-excludes-other-protocols."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "sqs-subscriber-count-aggregates-across-topics-and-excludes-other-protocols"

GROUP = "subscriber-count"

SERVICES = ["sns", "sqs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The account-wide subscription listing aggregates SQS subscribers across two topics into one
    total, with a per-topic breakdown, and excludes a non-SQS subscriber on one of those topics.
    """
    topic_a = _make_topic(ctx)
    topic_b = _make_topic(ctx)
    queues = [_make_queue(ctx) for _ in range(3)]
    subs = {
        _subscribe(ctx, topic_a, "sqs", queues[0]["arn"]): (topic_a, "sqs"),
        _subscribe(ctx, topic_a, "sqs", queues[1]["arn"]): (topic_a, "sqs"),
        _subscribe(ctx, topic_b, "sqs", queues[2]["arn"]): (topic_b, "sqs"),
    }
    # A non-SQS subscriber on the same topic: a Lambda endpoint is confirmed immediately (no
    # handshake), so it is listed exactly like an SQS one and only the Protocol filter excludes it.
    fn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{ctx.unique_name('sim2real-scn-nofn-')}"
    subs[_subscribe(ctx, topic_a, "lambda", fn)] = (topic_a, "lambda")
    assert all(a.startswith(f"{t}:") for a, (t, _) in subs.items()), (
        f"every SubscriptionArn should extend its topic ARN, got {sorted(subs)!r}"
    )

    listed = _poll(lambda: _subscriptions_of(ctx, [topic_a, topic_b]),
                   lambda s: len(s) == len(subs),
                   description=f"ListSubscriptions shows {len(subs)} subscriptions on our topics")
    got = {s["SubscriptionArn"]: (s["TopicArn"], s["Protocol"]) for s in listed}
    assert got == subs, f"ListSubscriptions reports {got!r}, expected {subs!r}"

    count = _sqs_count(listed)
    assert count == 3, (
        f"the protocol-filtered aggregate is {count!r}, expected 3 SQS subscribers across two "
        f"topics; listing was {[(s['TopicArn'][-12:], s['Protocol']) for s in listed]!r}"
    )
    per_topic = {t: sum(1 for s in listed if s["TopicArn"] == t and s["Protocol"] == "sqs")
                 for t in (topic_a, topic_b)}
    assert per_topic == {topic_a: 2, topic_b: 1}, (
        f"per-topic SQS subscriber counts are {per_topic!r}, expected 2 on the first topic and 1 "
        f"on the second"
    )
    endpoints = sorted(s["Endpoint"] for s in listed if s["Protocol"] == "sqs")
    assert endpoints == sorted(q["arn"] for q in queues), (
        f"the SQS subscribers' endpoints are {endpoints!r}, expected the three queue ARNs "
        f"{sorted(q['arn'] for q in queues)!r}"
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

    The account is shared with concurrent activity, so an unfiltered count is a snapshot of
    everything else running too. Narrowing to our own topics makes the expected number a property
    of the query: the account-wide listing, filtered client-side by protocol.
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
