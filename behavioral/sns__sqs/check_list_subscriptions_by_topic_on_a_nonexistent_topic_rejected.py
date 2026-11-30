"""list-subscriptions-by-topic-on-a-nonexistent-topic-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "list-subscriptions-by-topic-on-a-nonexistent-topic-rejected"

GROUP = "subscription-rejected"

SERVICES = ["sns", "sqs"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListSubscriptionsByTopic on a topic that never existed raises NotFound rather than returning
    an empty list. The positive control is a real topic, same call, listing its one subscriber.
    """
    real = _make_topic(ctx)
    sub = _subscribe(ctx, real, "sqs", _make_queue(ctx)["arn"])
    sns = ctx.client("sns")
    missing = f"{real}-missing"
    code, message = _error(lambda: sns.list_subscriptions_by_topic(TopicArn=missing))
    assert (code, message) == ("NotFound", "Topic does not exist"), (
        f"ListSubscriptionsByTopic on a missing topic raised ({code!r}, {message!r}), "
        f"expected ('NotFound', 'Topic does not exist')"
    )
    listed = _poll(lambda: _by_topic(ctx, real), lambda s: len(s) >= 1,
                   description="the real topic lists its subscriber")
    assert [s["SubscriptionArn"] for s in listed] == [sub], f"the real topic lists {listed!r}"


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
    """The AWS (code, message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: an emulator accepting
    input real AWS rejects is the strongest signal there is.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _make_topic(ctx, *, region=None, fifo=False) -> str:
    """A topic under ctx.unique_name, deleted on cleanup. Returns its ARN."""
    sns = ctx.client("sns", region=region)
    name = ctx.unique_name("sim2real-scn-subtopic-") + (".fifo" if fifo else "")
    attrs = {"FifoTopic": "true"} if fifo else {}
    arn = sns.create_topic(Name=name, Attributes=attrs,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=arn))
    return arn


def _make_queue(ctx, *, region=None, fifo=False) -> dict:
    """A queue under ctx.unique_name, deleted on cleanup. Returns {"url", "arn"}."""
    sqs = ctx.client("sqs", region=region)
    name = ctx.unique_name("sim2real-scn-subq-") + (".fifo" if fifo else "")
    attrs = {"FifoQueue": "true"} if fifo else {}
    url = sqs.create_queue(QueueName=name, Attributes=attrs,
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"url": url, "arn": arn}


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
