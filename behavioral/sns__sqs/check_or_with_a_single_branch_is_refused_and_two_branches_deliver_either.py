"""or-with-a-single-branch-is-refused-and-two-branches-deliver-either."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "or-with-a-single-branch-is-refused-and-two-branches-deliver-either"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

# An `$or` holding one object is no OR relationship; two objects are the legal neighbour.
_ONE_BRANCH = {"$or": [{"tier": ["gold"]}]}
_TWO_BRANCHES = {"$or": [{"tier": ["gold"]}, {"zone": ["north"]}]}
# label -> (tier, zone, must the two-branch policy deliver it); None omits the attribute
_CASES = {
    "tier-only": ("gold", None, True),
    "zone-only": (None, "north", True),
    "both": ("gold", "north", True),
    "neither": ("silver", "south", False),
    "bare": (None, None, False),
}
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _topic_queue(ctx, sqs, topic_arn: str, stem: str) -> tuple[str, str]:
    """A tagged queue that accepts SendMessage from ``topic_arn`` alone; returns (url, arn)."""
    url = sqs.create_queue(QueueName=ctx.unique_name(stem), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    return url, arn


def _attach(ctx, sns, topic_arn: str, queue_arn: str, attributes: dict) -> str:
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes=attributes, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return sub


def _subscribed_endpoints(sns, topic_arn: str) -> list[str]:
    pages = sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn)
    return [s["Endpoint"] for page in pages for s in page["Subscriptions"]]


def _publish(sns, topic_arn: str, label: str, tier, zone) -> None:
    attrs = {"label": {"DataType": "String", "StringValue": label}}
    for name, value in (("tier", tier), ("zone", zone)):
        if value is not None:
            attrs[name] = {"DataType": "String", "StringValue": value}
    sns.publish(TopicArn=topic_arn, Message=label, MessageAttributes=attrs)


def _drain(sqs, url: str) -> list[str]:
    """Bodies of one short receive; each received message is deleted."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=1).get("Messages", [])
    if msgs:
        sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)])
    return [m["Body"] for m in msgs]


def _until_live(sns, sqs, topic_arn: str, url: str) -> None:
    """Publish a value the filter admits until the filtered queue receives one."""
    for attempt in range(8):
        _publish(sns, topic_arn, f"warm-{attempt}", "gold", None)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if any(b.startswith("warm-") for b in _drain(sqs, url)):
                return
    raise AssertionError("the filtered subscription never delivered an admitted warm-up publish")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Subscribe refuses an attribute policy whose `$or` holds a single object and creates no
    subscription; the same `$or` with two objects is accepted and delivers a publish matching
    either branch, withholding one matching neither.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/and-or-logic.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-or1-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    filtered_url, filtered_arn = _topic_queue(ctx, sqs, topic_arn, "sim2real-xsvc-or1-f-")
    every_url, every_arn = _topic_queue(ctx, sqs, topic_arn, "sim2real-xsvc-or1-a-")

    one = json.dumps(_ONE_BRANCH, separators=(",", ":"))
    got = _refusal(lambda: sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=filtered_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true", "FilterPolicy": one}))
    # The parser reports where the single-object array closes: the policy's last character.
    want_msg = ("Invalid parameter: Attributes Reason: FilterPolicy: There must have at least 2 "
                f"Objects in $or relationship.\n at [Source: (String)\"{one}\"; line: 1, "
                f"column: {len(one)}]")
    assert got == ("InvalidParameter", want_msg), f"a one-object $or was answered {got!r}"
    endpoints = _subscribed_endpoints(sns, topic_arn)
    assert filtered_arn not in endpoints, (
        f"the refused Subscribe still left a subscription for its queue: {len(endpoints)} listed")

    sub = _attach(ctx, sns, topic_arn, filtered_arn,
                  {"RawMessageDelivery": "true", "FilterPolicy": json.dumps(_TWO_BRANCHES)})
    _attach(ctx, sns, topic_arn, every_arn, {"RawMessageDelivery": "true"})
    stored = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert json.loads(stored["FilterPolicy"]) == _TWO_BRANCHES, (
        f"the subscription stored FilterPolicy {stored['FilterPolicy']!r}")

    _until_live(sns, sqs, topic_arn, filtered_url)
    # The same listing now reports both accepted subscriptions, so the earlier absence was real.
    listed = _subscribed_endpoints(sns, topic_arn)
    assert sorted(listed) == sorted([filtered_arn, every_arn]), (
        f"after two accepted Subscribe calls the topic lists {len(listed)} subscriptions; "
        f"filtered queue listed: {filtered_arn in listed}, "
        f"unfiltered queue listed: {every_arn in listed}")

    start = time.monotonic()
    for label, (tier, zone, _) in _CASES.items():
        _publish(sns, topic_arn, label, tier, zone)

    every: set[str] = set()
    filtered: set[str] = set()
    deadline = start + 120
    while every < set(_CASES):
        assert time.monotonic() < deadline, (
            f"the unfiltered queue received only {sorted(every)!r} of {sorted(_CASES)!r}")
        every.update(b for b in _drain(sqs, every_url) if not b.startswith("warm-"))
        filtered.update(b for b in _drain(sqs, filtered_url) if not b.startswith("warm-"))
    latency = time.monotonic() - start

    # Withheld publishes are proven absent over a window derived from the control's latency.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        filtered.update(b for b in _drain(sqs, filtered_url) if not b.startswith("warm-"))

    want = {label for label, (_, _, delivered) in _CASES.items() if delivered}
    assert every == set(_CASES), f"the unfiltered queue received {sorted(every)!r}"
    assert filtered == want, (
        f"the two-object $or delivered {sorted(filtered)!r}; expected exactly {sorted(want)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
