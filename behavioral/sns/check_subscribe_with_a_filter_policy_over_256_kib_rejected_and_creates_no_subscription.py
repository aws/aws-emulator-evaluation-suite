"""subscribe-with-a-filter-policy-over-256-kib-rejected-and-creates-no-subscription."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscribe-with-a-filter-policy-over-256-kib-rejected-and-creates-no-subscription"
GROUP = "filter-policy"
SERVICES = ["sns"]

_MAX_BYTES = 262144


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sized_policy(total: int) -> str:
    """A filter policy on one key whose compact JSON text is ``total`` bytes long."""
    empty = json.dumps({"region": [""]}, separators=(",", ":"))
    text = json.dumps({"region": ["r" * (total - len(empty))]}, separators=(",", ":"))
    assert len(text.encode("utf-8")) == total, f"policy text is {len(text.encode('utf-8'))} bytes, wanted {total}"
    return text


def _subscriptions(sns, topic_arn: str) -> list[dict]:
    pages = sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn)
    return [s for page in pages for s in page["Subscriptions"]]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Subscribe with a FilterPolicy of 262145 bytes is refused with InvalidParameter and leaves the
    topic with no subscription; the same call at 262144 bytes subscribes the queue.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-subsize-topic-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:sim2real-subsize-topic-.+",
                        topic_arn), f"CreateTopic returned an ARN of an unexpected shape: {topic_arn.split(':')[:5]!r}"

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-subsize-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    # Deleting the topic removes any subscription a wrongly accepted call would have made.
    try:
        accepted = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                                 Attributes={"FilterPolicy": _sized_policy(_MAX_BYTES + 1)},
                                 ReturnSubscriptionArn=True)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"a {_MAX_BYTES + 1}-byte FilterPolicy was accepted: {accepted.get('SubscriptionArn')!r}")
    want = ("InvalidParameter",
            f"Invalid parameter: Attributes Reason: FilterPolicy: must be at most {_MAX_BYTES} bytes long in UTF-8 encoding")
    assert got == want, f"a {_MAX_BYTES + 1}-byte FilterPolicy: expected {want!r}, got {got!r}"

    after_refusal = _subscriptions(sns, topic_arn)
    assert after_refusal == [], f"the refused Subscribe left subscriptions on the topic: {len(after_refusal)}"

    at_max = _sized_policy(_MAX_BYTES)
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"FilterPolicy": at_max}, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic_arn)}:[0-9a-f-]{{36}}", sub), (
        f"an SQS subscription ARN must be the topic ARN plus a UUID, got shape {sub.split(':')[:5]!r}"
    )

    budget = 60.0
    start = time.monotonic()
    while True:
        listed = {(s["SubscriptionArn"], s["Endpoint"]) for s in _subscriptions(sns, topic_arn)}
        if listed == {(sub, queue_arn)}:
            break
        if time.monotonic() - start > budget:
            raise AssertionError(f"after {budget:.0f}s the topic listed {len(listed)} subscription(s), not only the new one")
        time.sleep(2)
    stored = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"].get("FilterPolicy")
    assert stored is not None and json.loads(stored) == json.loads(at_max), (
        f"the {_MAX_BYTES}-byte FilterPolicy was not stored as sent; stored {len(stored or '')} characters"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
