"""sqs-subscriber-without-a-queue-policy-is-counted-but-delivery-blocked."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "sqs-subscriber-without-a-queue-policy-is-counted-but-delivery-blocked"

GROUP = "subscriber-delivery"

SERVICES = ["sns", "sqs"]

#: The delivery wait, in seconds: SNS->SQS lands in seconds once the queue policy is
#: effective, but a policy set moments earlier can drop the first few publishes.
_DELIVERY_DEADLINE_S = 120


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A subscriber whose queue grants SNS nothing is counted like any other, but receives nothing until the grant is added.

    SNS confirms an SQS subscription without consulting the queue's policy, so a subscriber count can include one SNS is not authorised to deliver to.
    """
    topic = _make_topic(ctx)
    control = _make_queue(ctx, allow_topic=topic)
    broken = _make_queue(ctx)  # no policy: SNS may not SendMessage to it
    _subscribe(ctx, topic, "sqs", control["arn"])
    _subscribe(ctx, topic, "sqs", broken["arn"])
    count = _sqs_count(_poll(lambda: _subscriptions_of(ctx, [topic]), lambda s: len(s) == 2,
                             description="both subscriptions listed"))
    assert count == 2, f"both subscribers must be counted regardless of policy, got {count!r}"
    sns = ctx.client("sns")

    # Barrier: publish until the CONTROL receives, then require 3 further control deliveries.
    first = _publish_until(ctx, sns, topic, control["url"], label="pre")
    assert first is not None, f"the control queue never received within {_DELIVERY_DEADLINE_S}s"
    barrier = {sns.publish(TopicArn=topic, Message=f"pre-{ctx.unique_name('')}")["MessageId"]
               for _ in range(3)}
    arrived: set[str] = set()
    deadline = time.monotonic() + _DELIVERY_DEADLINE_S
    while time.monotonic() < deadline and not barrier <= arrived:
        arrived |= {json.loads(m["Body"])["MessageId"]
                    for m in _drain(ctx, control["url"], want=1, timeout_s=10.0)}
    assert barrier <= arrived, (
        f"the control received {sorted(arrived)!r}, expected the 3 barrier messages "
        f"{sorted(barrier)!r}"
    )
    leaked = _drain(ctx, broken["url"], want=1, timeout_s=10.0)
    assert leaked == [], (
        f"the policy-less queue received {len(leaked)} message(s) while the control received "
        f"{len(barrier) + 1}: {[m['Body'][:120] for m in leaked]!r}"
    )

    # Repair the ONE broken thing and require the same queue to receive.
    _allow_topic(ctx, broken["url"], broken["arn"], topic)
    repaired = _publish_until(ctx, sns, topic, broken["url"], label="post")
    assert repaired is not None, (
        f"after granting the topic SendMessage, the queue still received nothing within "
        f"{_DELIVERY_DEADLINE_S}s -- the barrier above proves nothing if it cannot receive at all"
    )


def _publish_until(ctx, sns, topic: str, url: str, *, label: str):
    """Publish a NEW message per round until one arrives at `url`; return its MessageId or None."""
    sent: set[str] = set()
    deadline = time.monotonic() + _DELIVERY_DEADLINE_S
    while time.monotonic() < deadline:
        sent.add(sns.publish(TopicArn=topic, Message=f"{label}-{ctx.unique_name('')}")["MessageId"])
        for m in _drain(ctx, url, want=1, timeout_s=10.0):
            mid = json.loads(m["Body"]).get("MessageId")
            if mid in sent:
                return mid
    return None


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

    The account-wide listing also reflects whatever else is running concurrently, so narrowing to
    our own topics makes the expected count a property of the query, not of the account.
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
