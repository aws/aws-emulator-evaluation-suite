"""redrive-policy-naming-a-topic-as-dead-letter-target-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "redrive-policy-naming-a-topic-as-dead-letter-target-rejected"
GROUP = "dead-letter"
SERVICES = ["sns", "sqs"]

_TAG = {"Key": "sim2real", "Value": "behavioral"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the refusal ``fn`` must raise; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _queue(sqs, name: str, ctx) -> tuple[str, str]:
    """Create a tagged queue -> (url, arn), its delete registered."""
    url = sqs.create_queue(QueueName=name, tags={_TAG["Key"]: _TAG["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    return url, arn["QueueArn"]


def _subscriptions_to(sns, topic_arn: str, endpoint: str) -> list:
    """Every subscription of ``topic_arn`` whose endpoint is ``endpoint``."""
    found = []
    for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn):
        found += [s for s in page["Subscriptions"] if s.get("Endpoint") == endpoint]
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A subscription's RedrivePolicy must name an SQS queue: a topic ARN as the dead-letter target
    is refused on Subscribe and on SetSubscriptionAttributes, leaving no subscription or policy.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-configure-dead-letter-queue.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    _url, queue_arn = _queue(sqs, ctx.unique_name("sim2real-xsvc-rdp-q-"), ctx)
    _dlq_url, dlq_arn = _queue(sqs, ctx.unique_name("sim2real-xsvc-rdp-dlq-"), ctx)
    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-rdp-t-"), Tags=[_TAG])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    other_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-rdp-other-"), Tags=[_TAG])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=other_arn), "NotFound"))

    bad_policy = json.dumps({"deadLetterTargetArn": other_arn})
    good_policy = json.dumps({"deadLetterTargetArn": dlq_arn})
    reason = "RedrivePolicy: deadLetterTargetArn must be a SQS queue"
    expected = ("InvalidParameter", f"Invalid parameter: Attributes Reason: {reason}")

    # Refused at subscribe time, and no subscription is left behind.
    got = _refusal(lambda: sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RedrivePolicy": bad_policy}, ReturnSubscriptionArn=True))
    assert got == expected, f"expected Subscribe to be refused with {expected!r}, got {got!r}"
    leftover = _subscriptions_to(sns, topic_arn, queue_arn)
    assert leftover == [], (
        f"expected the refused Subscribe to create no subscription, got {len(leftover)}"
    )

    # Legal neighbour: the same call naming an SQS queue succeeds and the policy reads back.
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RedrivePolicy": good_policy}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    stored = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
    assert json.loads(stored.get("RedrivePolicy", "{}")) == {"deadLetterTargetArn": dlq_arn}, (
        f"expected the accepted RedrivePolicy to name the dead-letter queue, got "
        f"{stored.get('RedrivePolicy')!r}"
    )

    # Refused on the live subscription too, which keeps the policy it had.
    got = _refusal(lambda: sns.set_subscription_attributes(
        SubscriptionArn=sub_arn, AttributeName="RedrivePolicy", AttributeValue=bad_policy))
    expected_set = ("InvalidParameter", f"Invalid parameter: {reason}")
    assert got == expected_set, (
        f"expected SetSubscriptionAttributes to be refused with {expected_set!r}, got {got!r}"
    )
    after = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
    assert json.loads(after.get("RedrivePolicy", "{}")) == {"deadLetterTargetArn": dlq_arn}, (
        f"expected the refused update to leave the dead-letter queue in place, got "
        f"{after.get('RedrivePolicy')!r}"
    )
    listed = _subscriptions_to(sns, topic_arn, queue_arn)
    assert [s["SubscriptionArn"] for s in listed] == [sub_arn], (
        f"expected exactly the one accepted subscription for the queue, got {len(listed)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
