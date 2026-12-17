"""fifo-topic-standard-queue-subscription-accepts-a-standard-dlq."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-standard-queue-subscription-accepts-a-standard-dlq"
GROUP = "subscription-redrive"
SERVICES = ["sns", "sqs"]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, name: str) -> tuple[str, str]:
    """Create a standard queue and return its URL and ARN."""
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                  "AWS.SimpleQueueService.NonExistentQueue")
    )
    got = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
    arn = got["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[-a-z]*:sqs:{ctx.region}:{ctx.account}:{re.escape(name)}", arn), (
        f"QueueArn for {name!r} has an unexpected form: {arn!r}"
    )
    return url, arn


def _receive_one(ctx, sqs, url: str, budget_s: float) -> dict:
    """The first message that reaches ``url`` within the budget."""
    deadline = time.monotonic() + max(20.0, min(budget_s, (ctx.time_left() or 900.0) - 30))
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=5).get(
            "Messages", []
        )
        if msgs:
            return msgs[0]
    raise AssertionError(f"no message reached the endpoint queue within {budget_s}s")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A FIFO topic takes a standard SQS subscriber whose RedrivePolicy names a standard DLQ:
    the subscription stores that policy, is confirmed at once, and delivers a published message.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    base = ctx.unique_name("sim2real-xsvc-fifo-redrive-")

    dlq_url, dlq_arn = _queue(ctx, sqs, f"{base}-dlq")
    ep_url, ep_arn = _queue(ctx, sqs, f"{base}-ep")

    topic_name = f"{base}.fifo"
    topic_arn = sns.create_topic(
        Name=topic_name,
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(rf"arn:aws[-a-z]*:sns:{ctx.region}:{ctx.account}:{re.escape(topic_name)}",
                        topic_arn), f"TopicArn has an unexpected form: {topic_arn!r}"

    # The endpoint queue admits only this topic as a sender.
    ep_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": ep_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=ep_url, Attributes={"Policy": json.dumps(ep_policy)})

    redrive = {"deadLetterTargetArn": dlq_arn}
    sub_arn = sns.subscribe(
        TopicArn=topic_arn,
        Protocol="sqs",
        Endpoint=ep_arn,
        Attributes={"RedrivePolicy": json.dumps(redrive)},
        ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic_arn)}:[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}"
                        r"-[0-9a-f]{12}",
                        sub_arn), f"SubscriptionArn has an unexpected form: {sub_arn!r}"

    attrs = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
    assert json.loads(attrs["RedrivePolicy"]) == redrive, (
        f"stored RedrivePolicy {attrs.get('RedrivePolicy')!r}, expected {redrive!r}"
    )
    assert attrs["PendingConfirmation"] == "false", (
        f"PendingConfirmation was {attrs.get('PendingConfirmation')!r} "
        "for a same-account sqs subscriber"
    )
    read = (attrs["Protocol"], attrs["Endpoint"], attrs["TopicArn"])
    assert read == ("sqs", ep_arn, topic_arn), (
        f"subscription reads back as {attrs.get('Protocol')!r} to a different endpoint or topic"
    )

    body = f"order-{base[-8:]}"
    sns.publish(TopicArn=topic_arn, Message=body, MessageGroupId="g1")
    got = _receive_one(ctx, sqs, ep_url, 120.0)
    envelope = json.loads(got["Body"])
    assert (envelope["Type"], envelope["Message"], envelope["TopicArn"]) == (
        "Notification", body, topic_arn,
    ), f"the endpoint queue received {envelope!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
