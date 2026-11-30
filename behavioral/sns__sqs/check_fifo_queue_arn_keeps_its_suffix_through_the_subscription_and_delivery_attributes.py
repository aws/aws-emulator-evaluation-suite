"""fifo-queue-arn-keeps-its-suffix-through-the-subscription-and-delivery-attributes."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-queue-arn-keeps-its-suffix-through-the-subscription-and-delivery-attributes"
GROUP = "fifo-naming"
SERVICES = ["sns", "sqs"]


def _remove(undo, *missing):
    """Teardown that raises unless the error says the resource no longer exists."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _first_message(sqs, url, limit_s=90.0):
    """The first message long-polled from ``url`` with every system attribute."""
    stop = time.monotonic() + limit_s
    while time.monotonic() < stop:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=10,
            MessageSystemAttributeNames=["All"],
        ).get("Messages", [])
        if batch:
            return batch[0]
    raise AssertionError(f"the subscribed FIFO queue received nothing in {limit_s}s")


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:data-plane",
      "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """A FIFO queue created with FifoQueue true keeps its .fifo name in its URL, ARN and the SNS
    subscription endpoint, and delivery carries the published group and deduplication ids.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-xsvc-fqa") + ".fifo"

    topic_arn = sns.create_topic(
        Name=name, Attributes={"FifoTopic": "true"},
        Tags=[{"Key": "sim2real", "Value": "fifo-arn"}],
    )["TopicArn"]
    ctx.on_cleanup(lambda arn=topic_arn: sns.delete_topic(TopicArn=arn))
    expected_arn = f"arn:{topic_arn.split(':')[1]}:sqs:{ctx.region}:{ctx.account}:{name}"
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": expected_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true",
                    "Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})},
        tags={"sim2real": "fifo-arn"},
    )["QueueUrl"]
    ctx.on_cleanup(_remove(lambda u=url: sqs.delete_queue(QueueUrl=u),
                           "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    assert url.endswith(f"/{ctx.account}/{name}"), (
        f"the queue URL path does not end in /<account>/{name}: {url.rsplit('/', 2)[-1]!r}"
    )
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert queue_arn == expected_arn, "QueueArn is not arn:<partition>:sqs:<region>:<account>:<name>"

    sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_remove(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    sub_attrs = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert sub_attrs["Endpoint"] == queue_arn, "the subscription endpoint is not the .fifo queue ARN"
    assert sub_attrs["Protocol"] == "sqs", f"subscription protocol is {sub_attrs['Protocol']!r}"
    assert sub_attrs["PendingConfirmation"] == "false", (
        f"an SQS subscription reported PendingConfirmation {sub_attrs['PendingConfirmation']!r}"
    )

    sent = sns.publish(TopicArn=topic_arn, Message="carry-ids", MessageGroupId="grp-a",
                       MessageDeduplicationId="dup-a")
    assert sent.get("SequenceNumber"), "a FIFO topic publish returned no SequenceNumber"
    msg = _first_message(sqs, url)
    system = msg["Attributes"]
    assert system.get("MessageGroupId") == "grp-a", (
        f"delivered MessageGroupId was {system.get('MessageGroupId')!r}, expected 'grp-a'"
    )
    assert system.get("MessageDeduplicationId") == "dup-a", (
        f"delivered MessageDeduplicationId was {system.get('MessageDeduplicationId')!r}"
    )
    assert system.get("SequenceNumber", "").isdigit(), (
        f"the queue's SequenceNumber is not numeric: {system.get('SequenceNumber')!r}"
    )
    envelope = json.loads(msg["Body"])
    assert (envelope["Message"], envelope["MessageId"]) == ("carry-ids", sent["MessageId"]), (
        f"the envelope carried {(envelope['Message'], envelope['MessageId'] == sent['MessageId'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
