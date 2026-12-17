"""numeric-range-filter-with-inverted-or-repeated-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "numeric-range-filter-with-inverted-or-repeated-bounds-rejected"
GROUP = "message-filtering"
SERVICES = ["sns", "sqs"]

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_SUB_GONE = ("NotFound",)

_KEPT = {"weight": [{"numeric": [">", 5, "<", 10]}]}
_INVERTED = {"weight": [{"numeric": [">", 10, "<", 5]}]}
_TWO_LOWER = {"weight": [{"numeric": [">", 1, ">=", 5]}]}


def _compact(policy):
    return json.dumps(policy, separators=(",", ":"))


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(Code, Message) of the refusal ``fn()`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _queue_arn(ctx, sqs, label):
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-sns-rng-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]


def _stored_policy(sns, sub):
    return json.loads(sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]["FilterPolicy"])


def _subscription_arns(sns, topic):
    pages = sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic)
    return sorted(s["SubscriptionArn"] for page in pages for s in page["Subscriptions"])


def _listing_settles_on(sns, topic, expected, budget_s=30.0):
    """Poll the topic's subscription listing until it equals ``expected``; raise when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = _subscription_arns(sns, topic)
        if listed == sorted(expected):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the topic lists {len(listed)} subscription(s) after {budget_s}s, "
                                 f"expected exactly {len(expected)}")
        time.sleep(1)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A numeric filter range whose lower bound is not below its upper bound, or that names two
    lower bounds, is refused on Subscribe and SetSubscriptionAttributes and changes nothing.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/numeric-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic = sns.create_topic(Name=ctx.unique_name("sim2real-sns-rng-"),
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(lambda t=topic: sns.delete_topic(TopicArn=t))

    kept_arn = _queue_arn(ctx, sqs, "kept")
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=kept_arn,
                        Attributes={"FilterPolicy": _compact(_KEPT)},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), *_SUB_GONE))
    assert _stored_policy(sns, sub) == _KEPT, (
        f"the ordered range must be stored as given, read {_stored_policy(sns, sub)!r}")

    refusals = {
        "inverted": (_INVERTED, "Invalid parameter: FilterPolicy: Bottom must be less than top"
                     f"\n at [Source: (String)\"{_compact(_INVERTED)}\"; line: 1, column: 37]"),
        "two lower bounds": (_TWO_LOWER, "Invalid parameter: FilterPolicy: Bad numeric range operator: >="
                             f"\n at [Source: (String)\"{_compact(_TWO_LOWER)}\"; line: 1, column: 34]"),
    }
    for label, (policy, message) in refusals.items():
        got = _refusal(lambda p=policy: sns.set_subscription_attributes(
            SubscriptionArn=sub, AttributeName="FilterPolicy", AttributeValue=_compact(p)))
        assert got == ("InvalidParameter", message), (
            f"SetSubscriptionAttributes with the {label} range: expected InvalidParameter "
            f"{message!r}, got {got!r}")
        assert _stored_policy(sns, sub) == _KEPT, (
            f"the refused {label} range replaced the stored policy: {_stored_policy(sns, sub)!r}")

    other_arn = _queue_arn(ctx, sqs, "other")
    for label, (policy, message) in refusals.items():
        subscribe_msg = message.replace("Invalid parameter: ", "Invalid parameter: Attributes Reason: ", 1)
        got = _refusal(lambda p=policy: sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=other_arn,
                                                      Attributes={"FilterPolicy": _compact(p)},
                                                      ReturnSubscriptionArn=True))
        assert got == ("InvalidParameter", subscribe_msg), (
            f"Subscribe with the {label} range: expected InvalidParameter {subscribe_msg!r}, got {got!r}")
        # A refused Subscribe creates nothing: the listing holds only the original subscription.
        _listing_settles_on(sns, topic, [sub])

    # The refused input's legal neighbour: the same queue with the bounds in order subscribes.
    fixed = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=other_arn,
                          Attributes={"FilterPolicy": _compact(_KEPT)},
                          ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=fixed: sns.unsubscribe(SubscriptionArn=s), *_SUB_GONE))
    _listing_settles_on(sns, topic, [sub, fixed])
    assert _stored_policy(sns, fixed) == _KEPT, (
        f"the ordered range on the second subscription reads back as {_stored_policy(sns, fixed)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
