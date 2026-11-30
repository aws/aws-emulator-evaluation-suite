"""subscribe-queue-arn-without-name-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscribe-queue-arn-without-name-rejected"
GROUP = "subscription"
SERVICES = ["sns", "sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _topic_endpoints(sns, topic_arn: str) -> list[str]:
    pages = sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn)
    return [s["Endpoint"] for page in pages for s in page["Subscriptions"]]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An sqs subscription whose endpoint is a queue ARN with its queue name cut off is refused
    and leaves no subscription, while the full ARN of the same queue subscribes.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-arncut-t-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-arncut-q-"), tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})

    good = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                         ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=good), "NotFound"))

    truncated = queue_arn.rsplit(":", 1)[0]
    try:
        bad = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=truncated,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=bad), "NotFound"))
        raise AssertionError("a queue ARN without its queue name was accepted as an sqs endpoint")
    assert got == ("InvalidParameter", "Invalid parameter: SQS endpoint ARN"), (
        f"subscribing a queue ARN without its name gave {got!r}")

    endpoints = _topic_endpoints(sns, topic_arn)
    assert endpoints == [queue_arn], (
        f"the topic lists {len(endpoints)} subscription(s); expected only the full queue ARN")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
